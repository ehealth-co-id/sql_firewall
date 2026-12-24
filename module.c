/*-------------------------------------------------------------------------
 *
 * module.c
 *		The rules module, and the names of checks.
 *
 * Each backend opens sql_firewall_rules once, when it first needs it, so a new
 * file takes effect for new connections without a restart.  Without a usable
 * one, statements are marked unassessed: that keeps them out of templates and
 * candidates, and guard blocks if a check it was told to use is missing.
 *
 * Not opened with load_external_function(): that fails the statement on a bad
 * file, and makes parallel workers open the file again, which may be another
 * one by then.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <dlfcn.h>
#include <fcntl.h>
#ifdef __linux__
#include <link.h>
#endif
#include <sys/stat.h>
#include <unistd.h>

#include "fmgr.h"
#include "miscadmin.h"
#include "storage/fd.h"

#include "sql_firewall_rules.h"

static const FwRules *rules = NULL;
static uint32 check_flags[FW_MODULE_CHECKS];	/* of rules->checks */

static const struct
{
	uint32		flag;
	const char *name;
}			risk_names[] =

{
	{FW_RISK_COMMENT, "comment"},
	{FW_RISK_UNKNOWN_TABLE, "unknown_table"},
	{FW_RISK_UNKNOWN_FUNCTION, "unknown_function"},
	{FW_RISK_UNKNOWN_UTILITY, "unknown_utility"},
	{FW_RISK_UNKNOWN_COLUMN, "unknown_column"},
	{FW_RISK_UNRESOLVED, "unresolved_check"},
};

static const struct
{
	uint32		flag;
	const char *name;
}			trait_names[] =

{
	{FW_TRAIT_UNASSESSED, "unassessed"},
	{FW_TRAIT_LOCKS, "locks"},
	{FW_TRAIT_WRITING_CTE, "writing_cte"},
	{FW_TRAIT_VOLATILE, "volatile_function"},
};

/* ---------------- loading ---------------- */

/*
 * Is the file cut short, as one still being copied is?  Opening it could crash
 * the backend, and with it the server.  The section headers come last.
 */
static bool
is_cut_short(const char *path)
{
	bool		result = false;
#ifdef __linux__
	ElfW(Ehdr) header;
	struct stat st;
	int			fd = OpenTransientFile(path, O_RDONLY | PG_BINARY);

	if (fd < 0)
		return false;			/* dlopen() says why */
	if (fstat(fd, &st) == 0)
		result = read(fd, &header, sizeof(header)) != sizeof(header) ||
			(memcmp(header.e_ident, ELFMAG, SELFMAG) == 0 &&
			 (uint64) header.e_shoff +
			 (uint64) header.e_shnum * header.e_shentsize > (uint64) st.st_size);
	CloseTransientFile(fd);
#endif
	return result;
}

/* Was the library built for this server? */
static bool
magic_matches(void *handle)
{
	PGModuleMagicFunction magic = (PGModuleMagicFunction)
		dlsym(handle, PG_MAGIC_FUNCTION_NAME_STRING);
	const Pg_magic_struct *theirs = magic ? magic() : NULL;
#if PG_VERSION_NUM >= 180000
	static const Pg_abi_values ours = PG_MODULE_ABI_DATA;

	return theirs && theirs->len == sizeof(Pg_magic_struct) &&
		memcmp(&theirs->abi_fields, &ours, sizeof(ours)) == 0;
#else
	static const Pg_magic_struct ours = PG_MODULE_MAGIC_DATA;

	return theirs && theirs->len == ours.len &&
		memcmp(theirs, &ours, ours.len) == 0;
#endif
}

/* What is wrong with the names of a module's checks, or NULL. */
static const char *
names_refusal(const char *const *names)
{
	for (int i = 0; names[i]; i++)
	{
		if (i >= FW_MODULE_CHECKS)
			return psprintf("it has more than %d checks", FW_MODULE_CHECKS);
		if (names[i][0] == '\0' || strlen(names[i]) >= NAMEDATALEN)
			return psprintf("\"%s\" is no name for a check", names[i]);
		for (int j = 0; j < lengthof(risk_names); j++)
			if (strcmp(names[i], risk_names[j].name) == 0)
				return psprintf("its check \"%s\" has the name of one in the core",
								names[i]);
	}
	if (!fw_store_name_checks(names, check_flags))
		return psprintf("the modules used since the server started have more than %d checks",
						FW_MODULE_CHECKS);
	return NULL;
}

/* Why the module can't be used, or NULL. */
static const char *
refusal(void *handle, const FwRules **found)
{
	FwRulesFn	get;
	const FwRules *module;
	const char *why;

	if (!magic_matches(handle))
		return "it was built for another PostgreSQL";
	get = (FwRulesFn) dlsym(handle, "sql_firewall_rules");
	module = get ? get() : NULL;
	if (!module)
		return "it is no rules module";
	if (module->abi != FW_RULES_ABI)
		return psprintf("it was built for rules interface %d, not %d",
						module->abi, FW_RULES_ABI);
	if (!module->build || !module->checks || !module->assess)
		return "it is incomplete";
	why = names_refusal(module->checks);
	if (!why)
		*found = module;
	return why;
}

const FwRules *
fw_rules(void)
{
	static bool tried = false;
	char		path[MAXPGPATH];
	void	   *handle = NULL;
	const char *why;

	/* the postmaster would hand it to every backend for good */
	if (tried || !IsUnderPostmaster)
		return rules;
	tried = true;

	snprintf(path, sizeof(path), "%s/sql_firewall_rules%s", pkglib_path,
			 DLSUFFIX);
	if (access(path, F_OK) != 0)
	{
		if (fw_store_module_warning_due())
			ereport(LOG,
					(errmsg("sql_firewall has no rules module: could not access \"%s\": %m",
							path),
					 errdetail("Statements are not assessed. Reported at most once a minute."),
					 errhidestmt(true)));
		return NULL;
	}

	if (is_cut_short(path))
		why = "the file is incomplete";
	else if ((handle = dlopen(path, RTLD_NOW | RTLD_LOCAL)) == NULL)
		why = pstrdup(dlerror());
	else
		why = refusal(handle, &rules);
	if (why)
	{
		if (handle)
			dlclose(handle);
		ereport(LOG,
				(errmsg("sql_firewall cannot use \"%s\": %s", path, why),
				 errdetail("This session does not assess statements."),
				 errhidestmt(true)));
	}
	else
		ereport(DEBUG1,
				(errmsg_internal("sql_firewall uses rules module \"%s\"",
								 rules->build)));
	return rules;
}

/* ---------------- names ---------------- */

static void
append_name(StringInfo out, const char *name)
{
	appendStringInfo(out, "%s%s", out->len ? ", " : "", name);
}

/* The names of the flags separated by commas, or NULL if there are none. */
char *
fw_risk_list(uint32 risks)
{
	StringInfoData out;

	initStringInfo(&out);
	for (int i = 0; i < FW_MODULE_CHECKS; i++)
		if (risks & FW_MODULE_CHECK(i))
			append_name(&out, fw_store_check_name(i));
	for (int i = 0; i < lengthof(risk_names); i++)
		if (risks & risk_names[i].flag)
			append_name(&out, risk_names[i].name);
	return out.len ? out.data : NULL;
}

/* The names of the traits, like fw_risk_list(). */
char *
fw_trait_list(uint32 risks)
{
	StringInfoData out;

	initStringInfo(&out);
	for (int i = 0; i < lengthof(trait_names); i++)
		if (risks & trait_names[i].flag)
			append_name(&out, trait_names[i].name);
	return out.len ? out.data : NULL;
}

/*
 * The flag of a check that this session can make, or 0.  One that only another
 * session's module has would never fire here.
 */
uint32
fw_risk_flag(const char *name)
{
	for (int i = 0; i < lengthof(risk_names); i++)
		if (strcmp(risk_names[i].name, name) == 0)
			return risk_names[i].flag;
	for (int i = 0; rules && rules->checks[i]; i++)
		if (strcmp(rules->checks[i], name) == 0)
			return check_flags[i];
	return 0;
}

/* The module's checks that fire on a query, and its keys. */
uint32
fw_rules_assess(const Query *query, FwKeys *keys)
{
	const FwRules *module = fw_rules();
	uint32		fired;
	uint32		flags = 0;

	keys->count = 0;
	if (!module)
		return FW_TRAIT_UNASSESSED;
	fired = module->assess(query);
	for (int i = 0; module->checks[i]; i++)
		if (fired & ((uint32) 1 << i))
			flags |= check_flags[i];
	if (module->keys)
	{
		int			count = module->keys(query, fw_digest_query, keys->digests,
										 FW_MAX_KEYS);

		keys->count = Max(0, Min(count, FW_MAX_KEYS));
	}
	return flags;
}

/* May keys allow a statement, or only be reported? */
bool
fw_keys_report_only(void)
{
	return !rules || rules->keys_report_only;
}
