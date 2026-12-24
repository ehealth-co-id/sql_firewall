/*-------------------------------------------------------------------------
 *
 * sql_firewall.c
 *		Module setup, hooks, and what follows from each decision.
 *
 * Statements are checked before they run: optimizable statements in
 * ExecutorStart, utility statements in ProcessUtility.  An optimizable
 * statement is fingerprinted when it is planned, and the plan carries the
 * digest to ExecutorStart.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <limits.h>

#include "access/parallel.h"
#include "access/xact.h"
#include "access/xlog.h"
#include "commands/dbcommands.h"
#include "commands/extension.h"
#include "executor/executor.h"
#include "mb/pg_wchar.h"
#include "miscadmin.h"
#include "optimizer/planner.h"
#include "parser/scansup.h"
#include "storage/ipc.h"
#include "tcop/tcopprot.h"
#include "tcop/utility.h"
#include "utils/builtins.h"
#include "utils/guc.h"
#include "utils/hsearch.h"
#include "utils/inval.h"
#include "utils/syscache.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/plancache.h"
#include "utils/timestamp.h"
#include "utils/varlena.h"

#include "sql_firewall_rules.h"

PG_MODULE_MAGIC;

void		_PG_init(void);

bool		fw_log_decisions = false;
int			fw_mode = FW_MODE_DISABLED;
bool		fw_emergency_off = false;
int			fw_max_rules = 5000;
int			fw_query_size = 1024;
int			fw_seal_after_days = 14;
char	   *fw_sensitive_functions = NULL;
char	   *fw_database = NULL;
char	   *fw_rule_set = NULL;
bool		fw_internal = false;
static char *fw_guard_checks = NULL;

#define DEFAULT_GUARD_CHECKS "unknown_table, unknown_function, unknown_utility"

/* set while running an EXPLAIN that has no rule */
static bool explaining_missed = false;

#define DEFAULT_SENSITIVE_FUNCTIONS \
	"pg_read_file,pg_read_binary_file,pg_stat_file,pg_ls_dir,lo_import," \
	"lo_export,set_config,current_setting,pg_terminate_backend," \
	"pg_cancel_backend,dblink,dblink_exec,dblink_connect"

static const struct config_enum_entry mode_options[] = {
	{"disabled", FW_MODE_DISABLED, false},
	{"learning", FW_MODE_LEARNING, false},
	{"permissive", FW_MODE_PERMISSIVE, false},
	{"guard", FW_MODE_GUARD, false},
	{"enforcing", FW_MODE_ENFORCING, false},
	{NULL, 0, false}
};

static shmem_request_hook_type prev_shmem_request_hook = NULL;
static shmem_startup_hook_type prev_shmem_startup_hook = NULL;
static planner_hook_type prev_planner = NULL;
static ExecutorStart_hook_type prev_ExecutorStart = NULL;
static ProcessUtility_hook_type prev_ProcessUtility = NULL;

/* A statement as it appears in a possibly multi-statement source string. */
typedef struct Statement
{
	const char *source;
	int			location;
	int			len;
	List	   *uses;			/* FwUse, once collected */
	const PlannedStmt *plan;	/* of an optimizable statement */
	const List *functions;		/* that it calls */
	const Node *utility;		/* of a utility statement */
	const FwSplit *split;		/* of an optimizable one */
	struct CachedUses *cached;	/* where uses came from */
	bool		ddl;
} Statement;

/* What to remember about a statement once it has passed the other checks. */
typedef struct Record
{
	FwKey		key;
	char	   *query;			/* NULL if there is nothing to record */
	FwStatus	status;			/* to learn, or observed or pending */
	uint32		risks;
	bool		missed;			/* there was no rule for it */
	FwSplit		split;
	NameData	role;
	List	   *uses;			/* of the statement, when learned or noted */
	struct CachedUses *cached;	/* where uses came from */
} Record;

/* see the trees made while planning, below */
static void hand_over_tree(const FwKey *key);

/*
 * The database's and the role's names are asked for several times for every
 * statement without a rule, so they are kept.  A connected database can't be
 * renamed; a role can.
 */
static const NameData *
my_database_name(void)
{
	static NameData name;
	static bool known = false;

	if (!known)
	{
		char	   *found = get_database_name(MyDatabaseId);

		if (found == NULL)
			ereport(ERROR,
					(errcode(ERRCODE_UNDEFINED_DATABASE),
					 errmsg("sql_firewall could not find the name of database %u",
							MyDatabaseId)));
		namestrcpy(&name, found);
		known = true;
	}
	return &name;
}

static Oid	named_role = InvalidOid;

static void
#if PG_VERSION_NUM >= 190000
forget_role(Datum arg, SysCacheIdentifier cacheid, uint32 hashvalue)
#else
forget_role(Datum arg, int cacheid, uint32 hashvalue)
#endif
{
	named_role = InvalidOid;
}

static const NameData *
my_role_name(void)
{
	static NameData name;
	static bool registered = false;
	Oid			role = GetUserId();

	if (!registered)
	{
		CacheRegisterSyscacheCallback(AUTHOID, forget_role, (Datum) 0);
		registered = true;
	}
	if (role != named_role)
	{
		namestrcpy(&name, GetUserNameFromId(role, false));
		named_role = role;
	}
	return &name;
}

/* Copy one statement out of its source string. */
static char *
statement_text(const Statement *statement)
{
	const char *source = statement->source;
	int			len = statement->len;

	if (statement->location > 0)
		source += statement->location;
	if (statement->location < 0 || len <= 0)
		len = strlen(source);

	while (len > 0 && scanner_isspace(*source))
		source++, len--;
	while (len > 0 && (scanner_isspace(source[len - 1]) || source[len - 1] == ';'))
		len--;

	return pnstrdup(source, len);
}

/*
 * A session in a rule set shares its rules with every other one in it.  They
 * are kept under the set's name and no role, which no role can be named.
 */
static void
make_key(FwKey *key, FwKind kind, const uint8 *digest)
{
	bool		shared = fw_rule_set[0] != '\0';

	memset(key, 0, sizeof(*key));
	if (shared)
		namestrcpy(&key->dbname, fw_rule_set);
	else
	{
		key->dbname = *my_database_name();
		key->rolename = *my_role_name();
	}
	key->kind = kind;
	memcpy(key->digest, digest, FW_DIGEST_LEN);
}

/*
 * Report something the firewall forbids: an error when enforcing, otherwise a
 * warning, counted either way.  The client learns only the message.
 */
void
fw_violation(const char *message, const char *detail_log)
{
	bool		permissive = (fw_mode == FW_MODE_PERMISSIVE);

	if (permissive)
		fw_count_warning();
	else
		fw_count_error();

	ereport(permissive ? WARNING : ERROR,
			(errcode(ERRCODE_S_R_E_PROHIBITED_SQL_STATEMENT_ATTEMPTED),
			 errmsg("%s", message),
			 errdetail_log("%s", detail_log)));
}

/* For the view of recent blocks. */
static void
note_recent(const char *reason, FwKind kind, const FwKey *key,
			const char *text, uint32 checks, bool blocked)
{
	FwRecent	recent;
	char	   *query = fw_normalize(text);
	int			len = pg_encoding_mbcliplen(GetDatabaseEncoding(), query,
											strlen(query), FW_RECENT_LEN - 1);

	memset(&recent, 0, sizeof(recent));
	recent.at = GetCurrentTimestamp();
	strlcpy(NameStr(recent.dbname), get_database_name(MyDatabaseId),
			NAMEDATALEN);
	strlcpy(NameStr(recent.rolename),
			GetUserNameFromId(GetUserId(), false), NAMEDATALEN);
	recent.kind = kind;
	recent.blocked = blocked;
	recent.checks = checks;
	strlcpy(recent.reason, reason, sizeof(recent.reason));
	if (key)
		memcpy(recent.digest, key->digest, FW_DIGEST_LEN);
	recent.encoding = GetDatabaseEncoding();
	memcpy(recent.query, query, len);
	fw_store_note_recent(&recent);
}

/*
 * A statement that has no rule.  With block, warn or fail, depending on the
 * mode: the client learns nothing but that.  Without, only note it.  The server
 * log says the rest either way.
 */
static void
reject(const char *reason, FwKind kind, const FwKey *key, const char *text,
	   uint32 risks, bool block)
{
	char	   *detail;

	char	   *rule = "";
	char	   *set = fw_rule_set[0] ?
		psprintf(", rule set \"%s\"", fw_rule_set) : "";

	if (key)
	{
		char		hex[FW_DIGEST_LEN * 2 + 1];

		for (int i = 0; i < FW_DIGEST_LEN; i++)
			sprintf(hex + i * 2, "%02x", key->digest[i]);
		rule = psprintf(". To allow it: SELECT sql_firewall_approve(%s, %s, '\\x%s') in database \"%s\"",
						quote_literal_cstr(NameStr(key->dbname)),
						quote_literal_cstr(NameStr(key->rolename)), hex,
						fw_database);
	}

	if (fw_risk_list(risks))
		rule = psprintf("%s. Risks: %s", rule, fw_risk_list(risks));

	detail = psprintf("%s: role \"%s\" (%u), database \"%s\" (%u)%s, %s statement%s. Statement: %s",
					  reason, GetUserNameFromId(GetUserId(), false),
					  GetUserId(), get_database_name(MyDatabaseId),
					  MyDatabaseId, set,
					  kind == FW_KIND_UTILITY ? "utility" : "optimizable",
					  rule, fw_normalize(text));
	note_recent(reason, kind, key, text, risks,
				block && fw_mode != FW_MODE_PERMISSIVE);
	if (block)
		fw_violation("Prohibited SQL statement", detail);
	else
		ereport(LOG,
				(errmsg("sql_firewall let a statement run that a check fired on"),
				 errdetail_log("%s", detail),
				 errhidestmt(true)));
}

/*
 * The checks that block in guard mode.  With a name this session has no check
 * for, such as one of a rules module that did not load, everything without a
 * rule is blocked: the check must not be missed silently.
 */
static uint32
guard_mask(void)
{
	static char *parsed = NULL;
	static uint32 mask = 0;
	uint32		new_mask = 0;
	char	   *new_parsed;
	char	   *old = parsed;
	char	   *names;
	List	   *list;
	ListCell   *lc;

	if (parsed && strcmp(parsed, fw_guard_checks) == 0)
		return mask;

	(void) fw_rules();			/* it may have some of them */
	names = pstrdup(fw_guard_checks);
	if (SplitIdentifierString(names, ',', &list))
		foreach(lc, list)
		{
			uint32		flag = fw_risk_flag(lfirst(lc));

			new_mask |= flag ? flag : FW_RISK_UNRESOLVED;
			if (!flag)
				ereport(LOG,
						(errmsg("sql_firewall has no check named \"%s\"",
								(char *) lfirst(lc)),
						 errdetail("In this session guard blocks every statement that has no rule."),
						 errhidestmt(true)));
		}
	pfree(names);

	/* may fail, so before anything kept is changed */
	new_parsed = MemoryContextStrdup(TopMemoryContext, fw_guard_checks);
	parsed = new_parsed;
	mask = new_mask;
	if (old)
		pfree(old);
	return mask;
}

static void
append_hex(StringInfo out, const uint8 *digest)
{
	for (int i = 0; i < FW_DIGEST_LEN; i++)
		appendStringInfo(out, "%02x", digest[i]);
}

/*
 * sql_firewall.log_decisions: one line per check, to learn why a statement did
 * or didn't match a rule.  Constants are removed from the statement.
 */
static void
log_decision(const char *decision, FwKind kind, const uint8 *digest,
			 uint32 risks, const Statement *statement)
{
	char		hex[FW_DIGEST_LEN * 2 + 1] = "-";
	char	   *text;
	StringInfoData parts;

	if (!fw_log_decisions)
		return;
	initStringInfo(&parts);
	if (statement->split && statement->split->split)
	{
		appendStringInfoString(&parts, ", base ");
		append_hex(&parts, statement->split->base);
		appendStringInfoString(&parts, ", filters");
		for (int i = 0; i < statement->split->nfilters; i++)
		{
			appendStringInfoChar(&parts, ' ');
			append_hex(&parts, statement->split->filters[i]);
		}
	}
	if (digest)
		for (int i = 0; i < FW_DIGEST_LEN; i++)
			sprintf(hex + i * 2, "%02x", digest[i]);
	text = pstrdup(fw_normalize(statement_text(statement)));
	for (char *p = text; *p; p++)
		if (*p == '\n' || *p == '\r')
			*p = ' ';

	ereport(LOG,
			(errmsg("sql_firewall decision: %s, %s%s%s, digest %s%s: %s",
					decision,
					kind == FW_KIND_UTILITY ? "utility" : "query",
					fw_rule_set[0] ? ", rule set " : "", fw_rule_set,
					hex, parts.data, text),
			 fw_risk_list(risks) && statement->uses ?
			 errdetail("Risks: %s\nUses: %s", fw_risk_list(risks),
					   fw_uses_text(statement->uses)) :
			 fw_risk_list(risks) ?
			 errdetail("Risks: %s", fw_risk_list(risks)) :
			 statement->uses ?
			 errdetail("Uses: %s", fw_uses_text(statement->uses)) : 0,
			 errhidestmt(true),
			 errhidecontext(true)));
}

/*
 * What statements use, by their keys.  The digest covers the names, so only a
 * change to a table that leaves it alone, such as to a row security policy,
 * can make an entry wrong: any change to a table empties the cache.
 */
typedef struct CachedUses
{
	FwKey		key;			/* must be first */
	List	   *uses;
	uint64		judged;			/* objects' generation of unknown, or 0 */
	uint32		unknown;		/* FW_RISK_UNKNOWN_* of the uses */
	uint64		learned;		/* objects' generation when all were known */
} CachedUses;

static HTAB *uses_cache = NULL;
static MemoryContext uses_context = NULL;
static bool uses_stale = false;

static void
forget_uses(Datum arg, Oid relid)
{
	uses_stale = true;
}

static List *
copy_uses(const List *uses)
{
	List	   *result = NIL;
	ListCell   *lc;

	foreach(lc, uses)
	{
		const FwUse *use = lfirst(lc);
		FwUse	   *copy = palloc(sizeof(FwUse));
		ListCell   *column;

		copy->action = use->action;
		copy->name = pstrdup(use->name);
		copy->columns = NIL;
		foreach(column, use->columns)
			copy->columns = lappend(copy->columns, pstrdup(lfirst(column)));
		result = lappend(result, copy);
	}
	return result;
}

static void
reset_uses_cache(void)
{
	static bool registered = false;
	HASHCTL		info = {.keysize = sizeof(FwKey), .entrysize = sizeof(CachedUses)};
	MemoryContext context;
	HTAB	   *cache;

	if (!registered)
	{
		CacheRegisterRelcacheCallback(forget_uses, (Datum) 0);
		registered = true;
	}

	/* may fail, so before the old one is given up; freed then by its parent */
	context = AllocSetContextCreate(CurrentMemoryContext,
									"sql_firewall uses",
									ALLOCSET_DEFAULT_SIZES);
	info.hcxt = context;
	cache = hash_create("sql_firewall uses", 64, &info,
						HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);

	/*
	 * A statement still running may hold the old entries, so they stay until
	 * its transaction ends.
	 */
	if (uses_context)
		MemoryContextSetParent(uses_context, TopTransactionContext);
	MemoryContextSetParent(context, TopMemoryContext);
	uses_context = context;
	uses_cache = cache;
	uses_stale = false;
}

/*
 * Collect what the statement uses, once, to outlive its transaction.  Reading
 * the names from the catalogs costs more than all the rest of a check.
 */
static void
collect_uses(Statement *statement, const FwKey *key)
{
	MemoryContext old;
	CachedUses *cached;
	List	   *uses;

	if (statement->uses || !statement->plan)
		return;
	if (!uses_cache ||
		(uses_stale && hash_get_num_entries(uses_cache) > 0))
		reset_uses_cache();

	cached = hash_search(uses_cache, key, HASH_FIND, NULL);
	if (!cached)
	{
		if (hash_get_num_entries(uses_cache) >= 500)
			reset_uses_cache();
		/* the lookups leave memory behind, so collect outside the cache */
		old = MemoryContextSwitchTo(PortalContext ? PortalContext :
									CurrentMemoryContext);
		uses = fw_collect_uses(statement->plan, statement->functions);
		MemoryContextSwitchTo(uses_context);
		uses = copy_uses(uses);
		MemoryContextSwitchTo(old);
		cached = hash_search(uses_cache, key, HASH_ENTER, NULL);
		cached->uses = uses;
		cached->judged = 0;
		cached->learned = 0;
	}
	statement->uses = cached->uses;
	statement->cached = cached;
}

/* Note a statement that has no rule; see fw_store_see(). */
static void
see(const Record *record, FwStatus status)
{
	char		uses[FW_USES_LEN];
	int			len = 0;
	bool		is_new;
	ListCell   *lc;

	foreach(lc, record->uses)
	{
		const FwUse *use = lfirst(lc);
		const char *action = fw_action_name(use->action);
		int			size = strlen(action) + strlen(use->name) + 2;

		/* leave room to say that not all of them fit */
		if (len + size >= FW_USES_LEN - 4)
		{
			memcpy(uses + len, "...", 4);
			len += 4;
			break;
		}
		len += sprintf(uses + len, "%s %s", action, use->name) + 1;
	}
	is_new = fw_store_see(&record->key, status, record->query,
						  GetDatabaseEncoding(), record->risks, uses, len,
						  &record->role, &record->split);
	hand_over_tree(&record->key);
	if (is_new && status == FW_PENDING && fw_mode == FW_MODE_LEARNING)
		ereport(LOG,
				(errmsg("sql_firewall does not learn DDL into a rule set; it waits for approval: %s",
						record->query),
				 errhidestmt(true)));
}

/*
 * A comment in what the client sent.  Statements run by functions have sources
 * of their own, which their authors may comment.
 */
static bool
is_commented(const Statement *statement)
{
	return debug_query_string &&
		strcmp(statement->source, debug_query_string) == 0 &&
		fw_has_comment(statement->source, statement->location, statement->len);
}

/* Is this a utility statement that a rule set has to know? */
static bool
needs_knowing(const Node *utility)
{
	/* a cursor's query and an explained one are checked when they start */
	return !IsA(utility, TransactionStmt) && !IsA(utility, FetchStmt) &&
		!IsA(utility, ClosePortalStmt) && !IsA(utility, DeclareCursorStmt) &&
		!IsA(utility, ExplainStmt);
}

/* What a statement without a rule uses that its rule set never did. */
static uint32
unknown_checks(const FwKey *key, const Statement *statement)
{
	uint32		checks = 0;
	CachedUses *cached = statement->cached;
	uint64		generation = fw_store_objects_generation();
	ListCell   *lc;

	/* judged already, and nothing has become known or unknown since */
	if (cached && cached->judged == generation)
		checks = cached->unknown;
	else if (statement->uses)
	{
		int			count = list_length(statement->uses);
		FwObjectKey *keys = palloc(count * sizeof(FwObjectKey));
		bool	   *known = palloc(count * sizeof(bool));
		bool	   *sealed = palloc(count * sizeof(bool));
		int			i = 0;

		foreach(lc, statement->uses)
		{
			const FwUse *use = lfirst(lc);

			fw_object_key(&keys[i++], key, use->action, use->name);
		}
		fw_store_objects_known(keys, count, known, sealed, NULL);
		i = 0;
		foreach(lc, statement->uses)
		{
			const FwUse *use = lfirst(lc);

			if (!known[i])
				checks |= use->action == FW_USE_FUNCTION ?
					FW_RISK_UNKNOWN_FUNCTION : FW_RISK_UNKNOWN_TABLE;
			else if (sealed[i] &&
					 !fw_store_columns_known(&keys[i], use->columns))
				checks |= FW_RISK_UNKNOWN_COLUMN;
			i++;
		}
		if (cached)
		{
			cached->unknown = checks;
			cached->judged = generation;
		}
	}
	if (statement->utility && needs_knowing(statement->utility))
		checks |= FW_RISK_UNKNOWN_UTILITY;
	return checks;
}

/* Count a statement without a rule, and each check that fired on it. */
static void
count_checks(const char *rolename, uint32 checks)
{
	fw_store_count_checks(NameStr(*my_database_name()), rolename, checks);
}

/* Are all the tables of the statement enabled for templates? */
static bool
tables_templated(const FwKey *key, const Statement *statement)
{
	bool		any = false;
	ListCell   *lc;

	foreach(lc, statement->uses)
	{
		const FwUse *use = lfirst(lc);
		FwObjectKey object;
		bool		known,
					sealed,
					templated;

		if (use->action == FW_USE_FUNCTION)
			continue;
		fw_object_key(&object, key, use->action, use->name);
		fw_store_objects_known(&object, 1, &known, &sealed, &templated);
		if (!templated)
			return false;
		any = true;
	}
	return any;
}

/*
 * May a parent or a template allow a statement that has no rule?  NULL if so,
 * otherwise why not.  Only statements that no check fires on ever match.
 */
static const char *
template_refusal(const Record *record, const Statement *statement)
{
	FwKey		parent;
	int			confirmations;
	FwVerdict	verdict;

	if (!record->split.split)
		return "not split";
	if (record->risks & FW_TRAIT_UNASSESSED)
		return "not assessed";
	if (record->risks & ~FW_TRAITS)
		return "flagged";

	/* a refusal of any rule of the base turns parents off too */
	verdict = fw_template_match(&record->key, &record->split, &confirmations);
	if (verdict == FW_TPL_REFUSED)
		return "refused";

	/* a person approved exactly this base with these filters */
	parent = record->key;
	parent.kind = FW_KIND_PARENT;
	fw_parent_digest(record->split.base,
					 (const uint8 *) record->split.filters,
					 record->split.nfilters, parent.digest);
	if (fw_store_check(&parent) == FW_ALLOWED)
		return NULL;

	switch (verdict)
	{
		case FW_TPL_NONE:
			return "no template";
		case FW_TPL_REFUSED:
			return "refused";
		case FW_TPL_UNSUPPORTED:
			return "not enough support";
		case FW_TPL_UNCONFIRMED:
			return psprintf("unconfirmed, %d of 2", confirmations);
		case FW_TPL_FITS:
			break;
	}
	return tables_templated(&record->key, statement) ? NULL :
		"table not enabled";
}

/*
 * May the rule of another statement, which the rules module names, allow one
 * that has none?  Like templates, only if no check fires on it.  A refused one
 * stops it.
 */
/* A statement that can't be told from others: no rule can allow it. */
static void
reject_unfingerprinted(FwKind kind, const Statement *statement)
{
	char	   *text = statement_text(statement);

	if (fw_mode == FW_MODE_LEARNING)
		ereport(WARNING,
				(errmsg("sql_firewall cannot learn this statement"),
				 errdetail("It could not be fingerprinted; the server log says why."),
				 errdetail_log("It could not be fingerprinted. Role \"%s\", database \"%s\". Statement: %s",
							   GetUserNameFromId(GetUserId(), false),
							   get_database_name(MyDatabaseId),
							   fw_normalize(text))));
	else
		reject("statement has no fingerprint", kind, NULL, text, 0, true);
}

/* Keep the text for remember(). */
static void
keep_text(Record *record, const char *text)
{
	/* this has to outlive the statement's own transaction, for VACUUM */
	MemoryContext old = MemoryContextSwitchTo(PortalContext ? PortalContext :
											  CurrentMemoryContext);

	record->query = pstrdup(fw_normalize(text));
	MemoryContextSwitchTo(old);
}

/*
 * Fill in what to remember of a statement without a rule, and count the checks
 * that fire on it.  Returns those.
 */
static uint32
assess_missed(uint32 risks, Statement *statement, Record *record)
{
	uint32		checks = risks & ~FW_TRAITS;

	record->role = *my_role_name();
	collect_uses(statement, &record->key);
	if (is_commented(statement))
		checks |= FW_RISK_COMMENT;
	/* while learning everything is new */
	if (fw_mode != FW_MODE_LEARNING)
		checks |= unknown_checks(&record->key, statement);
	count_checks(NameStr(record->role), checks);

	record->risks = checks | (risks & FW_TRAITS);
	record->uses = statement->uses;
	record->missed = true;
	record->status = fw_mode == FW_MODE_LEARNING ? FW_LEARNED : FW_OBSERVED;
	/* DDL would reach every database and role of the set: a person decides */
	if (fw_mode == FW_MODE_LEARNING && fw_rule_set[0] && statement->ddl)
		record->status = FW_PENDING;
	return checks;
}

/*
 * Say what was decided about a statement without a rule; doesn't return if it
 * is blocked.  What a check finds in one that runs is reported once: to the
 * client in permissive mode, to the server log in guard mode.  why is the
 * reason that no template allows it, if that was asked.
 */
static void
report_missed(FwAct act, FwCheck check, FwKind kind, const FwKey *key,
			  const char *text, uint32 checks, const char *why)
{
	if (act == FW_ACT_RUN)
		return;
	if (check == FW_IS_REFUSED)
		reject("statement is refused", kind, key, text, checks, true);
	else if (act == FW_ACT_BLOCK && fw_mode == FW_MODE_GUARD)
		reject("blocked by guard", kind, key, text, checks, true);
	else if (act == FW_ACT_BLOCK)
		reject(why ? psprintf("no matching rule (template: %s)", why) :
			   "no matching rule", kind, key, text, checks, true);
	else if ((checks & ~fw_store_seen_checks(key)) != 0)
		reject((checks & guard_mask()) != 0 ?
			   "no matching rule, guard would block" : "no matching rule",
			   kind, key, text, checks, fw_mode == FW_MODE_PERMISSIVE);
	else if (fw_mode == FW_MODE_PERMISSIVE)
		fw_count_warning();
}

/* Report what lets, or would let, a statement without a rule through. */
static void
report_allowing(const char *reason, const Record *record, const char *text,
				uint32 checks)
{
	note_recent(reason, FW_KIND_QUERY, &record->key, text, checks, false);
	ereport(LOG,
			(errmsg("sql_firewall: %s: %s", reason, fw_normalize(text)),
			 errhidestmt(true)));
}

/* The log-only form of templates: what enforcing would let through. */
static void
report_template(const Record *record, const Statement *statement,
				const char *text, uint32 checks)
{
	const char *reason = template_refusal(record, statement);

	/* no table is enabled at first, and what would fit is wanted then */
	if (reason == NULL)
		reason = "a template would allow it";
	else if (strcmp(reason, "table not enabled") == 0)
		reason = "a template would allow it, if its tables were enabled";
	else
		return;
	report_allowing(reason, record, text, checks);
}

/*
 * May a parent or a template allow a statement without a rule when enforcing?
 * Otherwise *why says why no template does.
 */
static bool
allowed_without_rule(const Record *record, const Statement *statement,
					 const char **why)
{
	*why = template_refusal(record, statement);
	if (*why != NULL)
		return false;
	log_decision("allowed by template", FW_KIND_QUERY, record->key.digest,
				 record->risks, statement);
	return true;
}

/* Decide about a statement that no rule allows, report it and record it. */
static void
check_missed(FwCheck check, FwKind kind, uint32 risks, Statement *statement,
			 Record *record)
{
	uint32		checks = assess_missed(risks, statement, record);
	bool		templated = false;
	const char *why = NULL;
	char	   *text;
	FwAct		act;

	/* when enforcing, a parent or a template may still allow it */
	if (fw_mode == FW_MODE_ENFORCING && check == FW_NO_RULE &&
		kind == FW_KIND_QUERY)
		templated = allowed_without_rule(record, statement, &why);
	/* reported with the others, but it says nothing of the statement */
	if (fw_mode == FW_MODE_GUARD)
		checks |= guard_mask() & FW_RISK_UNRESOLVED;
	act = fw_decide(fw_mode, check, templated, checks, guard_mask());

	/* a rejection never gets further, so note it now */
	if (act == FW_ACT_BLOCK)
	{
		record->query = fw_normalize(statement_text(statement));
		see(record, FW_PENDING);
		record->query = NULL;
	}
	/* mostly it has been seen, and then there is nothing to report or note */
	else if (check != FW_IS_REFUSED &&
			 (fw_mode == FW_MODE_PERMISSIVE || fw_mode == FW_MODE_GUARD) &&
			 fw_store_seen_again(&record->key, FW_OBSERVED, record->risks,
								 &record->role))
	{
		if (act == FW_ACT_REPORT && fw_mode == FW_MODE_PERMISSIVE)
			fw_count_warning();
		return;
	}

	text = statement_text(statement);
	report_missed(act, check, kind, &record->key, text, checks, why);
	if (fw_mode == FW_MODE_PERMISSIVE && check == FW_NO_RULE &&
		kind == FW_KIND_QUERY)
		report_template(record, statement, text, checks);
	keep_text(record, text);
}

/*
 * Check a statement before it runs; digest is NULL if it has none.  The text
 * is copied only if there is no rule.  *record says what to remember after
 * PostgreSQL has accepted it.
 */
static void
check_statement(FwKind kind, const uint8 *digest, uint32 risks,
				Statement *statement, Record *record)
{
	FwCheck		check;

	record->query = NULL;
	record->uses = NIL;

	if (digest == NULL)
	{
		log_decision("no fingerprint", kind, NULL, 0, statement);
		reject_unfingerprinted(kind, statement);
		return;
	}

	make_key(&record->key, kind, digest);
	record->risks = risks;
	if (statement->split)
		record->split = *statement->split;
	/* learned whether or not the statement has or gets a rule */
	if (fw_mode == FW_MODE_LEARNING || fw_log_decisions)
		collect_uses(statement, &record->key);
	if (fw_mode == FW_MODE_LEARNING)
	{
		record->uses = statement->uses;
		record->cached = statement->cached;
	}

	check = fw_store_check(&record->key);
	log_decision(check == FW_ALLOWED ? "allowed" :
				 check == FW_NOT_LOADED ? "rules not loaded" :
				 check == FW_IS_REFUSED ? "refused" : "no rule", kind,
				 digest, risks, statement);

	/* it has a row, which may have no tree yet */
	if (check == FW_ALLOWED || check == FW_IS_REFUSED)
		hand_over_tree(&record->key);
	if (check == FW_ALLOWED)
		return;
	/* learning blocks nothing, but learns nothing of a refused statement */
	if (check == FW_IS_REFUSED && fw_mode == FW_MODE_LEARNING)
		record->uses = NIL;
	/* without the rules, don't claim that there is none for this statement */
	else if (check == FW_NOT_LOADED &&
			 fw_decide(fw_mode, check, false, 0, 0) != FW_ACT_RUN)
		fw_violation("SQL firewall rules are not loaded",
					 psprintf("The rules in database \"%s\" are not loaded or not current. Statement: %s",
							  fw_database,
							  fw_normalize(statement_text(statement))));
	else
		check_missed(check, kind, risks, statement, record);
}

/* The columns of a table action.  Returns false if there was no room. */
static bool
learn_columns(const FwObjectKey *key, const List *columns)
{
	bool		room = true;
	ListCell   *lc;

	foreach(lc, columns)
	{
		if (fw_store_learn_column(key, lfirst(lc)))
			continue;
		room = false;
		if (fw_store_full_warning_due())
			ereport(WARNING,
					(errmsg("sql_firewall cannot know more than %d columns",
							FW_MAX_COLUMNS)));
	}
	return room;
}

/* Everything a statement uses.  Returns false if there was no room. */
static bool
learn_uses(const Record *record)
{
	bool		room = true;
	ListCell   *lc;

	foreach(lc, record->uses)
	{
		const FwUse *use = lfirst(lc);
		FwObjectKey key;

		fw_object_key(&key, &record->key, use->action, use->name);
		if (fw_store_learn_object(&key))
		{
			room &= learn_columns(&key, use->columns);
			continue;
		}
		room = false;
		if (fw_store_full_warning_due())
			ereport(WARNING,
					(errmsg("sql_firewall cannot know more than %d tables and functions",
							FW_MAX_OBJECTS)));
	}
	return room;
}

/* Add columns to the tables already known. */
static void
observe_uses(const Record *record)
{
	ListCell   *lc;

	foreach(lc, record->uses)
	{
		const FwUse *use = lfirst(lc);
		FwObjectKey key;
		bool		known;
		bool		sealed;

		fw_object_key(&key, &record->key, use->action, use->name);
		fw_store_objects_known(&key, 1, &known, &sealed, NULL);
		/* a sealed table action takes no more columns from traffic */
		if (known && !sealed)
			(void) learn_columns(&key, use->columns);
	}
}

/*
 * Learning records the tables and functions a statement used, with the columns.
 * Statements observed in permissive mode only add columns to tables already
 * known.
 */
static void
learn_objects(const Record *record)
{
	/* a standby can't write */
	if (record->uses == NIL || RecoveryInProgress())
		return;

	if (fw_mode == FW_MODE_LEARNING)
	{
		CachedUses *cached = record->cached;
		uint64		generation = fw_store_objects_generation();

		/* learned already, and nothing has become known or unknown since */
		if (cached && cached->learned == generation)
			return;
		/* learning anything changes the generation, so then it won't match */
		if (learn_uses(record) && cached)
			cached->learned = generation;
	}
	else if ((fw_mode == FW_MODE_PERMISSIVE || fw_mode == FW_MODE_GUARD) &&
			 record->query != NULL && record->status == FW_OBSERVED)
		observe_uses(record);
}

/* Runs after the statement got through; needs no catalog access. */
static void
remember(const Record *record)
{
	learn_objects(record);

	if (record->query == NULL)
		return;

	/* a standby can't write rules */
	if (record->status == FW_LEARNED && RecoveryInProgress())
		see(record, FW_OBSERVED);
	else if (record->status != FW_LEARNED)
		see(record, record->status);
	else if (fw_store_learn(&record->key, record->query,
							GetDatabaseEncoding(), record->risks,
							&record->split))
		hand_over_tree(&record->key);
	else if (fw_store_full_warning_due())
		ereport(WARNING,
				(errmsg("sql_firewall cannot learn more than %d rules",
						fw_max_rules),
				 errdetail_log("Not learned for role \"%s\", database \"%s\": %s",
							   GetUserNameFromId(GetUserId(), false),
							   get_database_name(MyDatabaseId), record->query),
				 errhint("Raise sql_firewall.max and restart, or delete unused rules.")));
}

static bool
is_active(void)
{
	return fw_mode != FW_MODE_DISABLED && !fw_emergency_off &&
		!IsBinaryUpgrade && !creating_extension && !fw_internal &&
		!IsParallelWorker();
}

/*
 * Trees made while planning, until their statements are stored.  A statement
 * is planned before it is known whether it will be.
 */
#define PENDING_TREES	16

static struct
{
	uint8		digest[FW_DIGEST_LEN];
	char	   *data;			/* NULL if the slot is free */
	int			len;
}			pending_trees[PENDING_TREES];
static int	next_pending = 0;

/* Statements known to have their tree, which spares looking again. */
#define KNOWN_TREES		64

static struct
{
	uint8		digest[FW_DIGEST_LEN];
	Oid			userid;
	uint64		generation;		/* of the rules; 0 if the slot is free */
}			known_trees[KNOWN_TREES];

/* Make the statement's tree, if it is to be stored and has none. */
static void
make_tree(const Query *query, const uint8 *digest)
{
	int			slot = digest[0] % KNOWN_TREES;
	uint64		generation;
	FwKey		key;
	StringInfoData tree;

	/* a standby saves nothing */
	if (!fw_store_records_trees() || RecoveryInProgress())
		return;
	generation = fw_store_generation();
	if (known_trees[slot].generation == generation &&
		known_trees[slot].userid == GetUserId() &&
		memcmp(known_trees[slot].digest, digest, FW_DIGEST_LEN) == 0)
		return;
	for (int i = 0; i < PENDING_TREES; i++)
		if (pending_trees[i].data &&
			memcmp(pending_trees[i].digest, digest, FW_DIGEST_LEN) == 0)
			return;

	make_key(&key, FW_KIND_QUERY, digest);
	if (!fw_store_wants_tree(&key))
	{
		memcpy(known_trees[slot].digest, digest, FW_DIGEST_LEN);
		known_trees[slot].userid = GetUserId();
		known_trees[slot].generation = generation;
		return;
	}

	initStringInfo(&tree);
	fw_tree(query, &tree);
	elog(DEBUG2, "sql_firewall made a tree of %d bytes", tree.len);
	slot = next_pending++ % PENDING_TREES;
	if (pending_trees[slot].data)
		pfree(pending_trees[slot].data);
	memcpy(pending_trees[slot].digest, digest, FW_DIGEST_LEN);
	pending_trees[slot].len = tree.len;
	pending_trees[slot].data = MemoryContextAlloc(TopMemoryContext,
												  Max(tree.len, 1));
	memcpy(pending_trees[slot].data, tree.data, tree.len);
	pfree(tree.data);
}

/* The statement is stored, or is about to be: its tree goes with it. */
static void
hand_over_tree(const FwKey *key)
{
	if (key->kind != FW_KIND_QUERY)
		return;
	for (int i = 0; i < PENDING_TREES; i++)
		if (pending_trees[i].data &&
			memcmp(pending_trees[i].digest, key->digest, FW_DIGEST_LEN) == 0)
		{
			fw_store_put_tree(key, pending_trees[i].data,
							  pending_trees[i].len);
			pfree(pending_trees[i].data);
			pending_trees[i].data = NULL;
		}
}

static PlannedStmt *
#if PG_VERSION_NUM >= 190000
fw_planner(Query *parse, const char *query_string, int cursorOptions,
		   ParamListInfo boundParams, ExplainState *es)
#else
fw_planner(Query *parse, const char *query_string, int cursorOptions,
		   ParamListInfo boundParams)
#endif
{
	uint8		digest[FW_DIGEST_LEN];
	FwSplit		split;
	bool		fingerprinted = false;
	uint32		risks = 0;
	List	   *functions = NIL;
	PlannedStmt *result;

	/* before planning, which scribbles on the query */
	if (is_active())
		fingerprinted = fw_fingerprint_query(parse, digest, &risks, &functions,
											 &split);
	if (fingerprinted)
		make_tree(parse, digest);

#if PG_VERSION_NUM >= 190000
	if (prev_planner)
		result = prev_planner(parse, query_string, cursorOptions, boundParams,
							  es);
	else
		result = standard_planner(parse, query_string, cursorOptions,
								  boundParams, es);
#else
	if (prev_planner)
		result = prev_planner(parse, query_string, cursorOptions, boundParams);
	else
		result = standard_planner(parse, query_string, cursorOptions,
								  boundParams);
#endif

	if (fingerprinted)
		fw_plan_attach(result, digest, risks, functions, &split);
	return result;
}

static void
check_query(QueryDesc *queryDesc, Record *record)
{
	PlannedStmt *pstmt = queryDesc->plannedstmt;
	uint8		digest[FW_DIGEST_LEN];
	Statement	statement = {queryDesc->sourceText, pstmt->stmt_location,
	pstmt->stmt_len};

	uint32		risks;
	List	   *functions;
	FwSplit		split;
	bool		known = fw_plan_fetch(pstmt, digest, &risks, &functions, &split);

	statement.plan = pstmt;
	statement.split = known ? &split : NULL;
	statement.functions = known ? functions : NIL;
	check_statement(FW_KIND_QUERY, known ? digest : NULL, risks, &statement,
					record);
}

/*
 * EXPLAIN plans its query without running it.  If the EXPLAIN had no rule,
 * the query's tables and functions are judged here.
 */
static void
check_explained(QueryDesc *queryDesc)
{
	PlannedStmt *pstmt = queryDesc->plannedstmt;
	Statement	statement = {queryDesc->sourceText, pstmt->stmt_location,
	pstmt->stmt_len};
	uint8		digest[FW_DIGEST_LEN];
	uint32		risks;
	List	   *functions;
	FwSplit		split;
	FwKey		key;
	uint32		checks;

	if (!fw_plan_fetch(pstmt, digest, &risks, &functions, &split))
		return;
	make_key(&key, FW_KIND_QUERY, digest);
	if (fw_store_check(&key) == FW_ALLOWED)
		return;
	statement.plan = pstmt;
	statement.functions = functions;
	collect_uses(&statement, &key);
	checks = unknown_checks(&key, &statement);
	if (!(checks & guard_mask()))
		return;
	if (fw_mode == FW_MODE_GUARD)
		reject("blocked by guard", FW_KIND_QUERY, &key,
			   statement_text(&statement), checks, true);
	else
	{
		count_checks(GetUserNameFromId(GetUserId(), false), checks);
		reject("no matching rule, guard would block", FW_KIND_QUERY, &key,
			   statement_text(&statement), checks, false);
	}
}

/*
 * A foreign key's own statements run as the table's owner, whose tables the
 * owner may never have used.  PostgreSQL makes them from the constraint.
 */
static bool
is_foreign_key_action(void)
{
	return (fw_mode == FW_MODE_PERMISSIVE || fw_mode == FW_MODE_GUARD) &&
		InNoForceRLSOperation();
}

static void
fw_ExecutorStart(QueryDesc *queryDesc, int eflags)
{
	Record		record = {0};

	/*
	 * Parallel workers run a plan the leader already checked.  EXPLAIN without
	 * ANALYZE executes nothing and was checked as a utility statement.
	 */
	if (is_active() && !is_foreign_key_action())
	{
		if (!(eflags & EXEC_FLAG_EXPLAIN_ONLY))
			check_query(queryDesc, &record);
		else if (explaining_missed &&
				 (fw_mode == FW_MODE_GUARD || fw_mode == FW_MODE_PERMISSIVE))
			check_explained(queryDesc);
	}

	if (prev_ExecutorStart)
		prev_ExecutorStart(queryDesc, eflags);
	else
		standard_ExecutorStart(queryDesc, eflags);

	/* permissions have been checked by now */
	remember(&record);
}

/*
 * EXECUTE is checked when the prepared plan starts, but its arguments are
 * evaluated before that.  Only arguments that run no code need no rule.
 */
static bool
has_only_plain_arguments(ExecuteStmt *stmt)
{
	ListCell   *lc;

	foreach(lc, stmt->params)
	{
		if (!IsA(lfirst(lc), A_Const) && !IsA(lfirst(lc), ParamRef))
			return false;
	}
	return true;
}

static void
fw_ProcessUtility(PlannedStmt *pstmt, const char *queryString,
				  bool readOnlyTree, ProcessUtilityContext context,
				  ParamListInfo params, QueryEnvironment *queryEnv,
				  DestReceiver *dest, QueryCompletion *qc)
{
	Node	   *parsetree = pstmt->utilityStmt;
	Record		record = {0};

	/*
	 * The prepared plan is checked when it starts, so PREPARE, DEALLOCATE and
	 * a plain EXECUTE need no rule.  Subcommands are part of a statement that
	 * was already checked.  In an aborted transaction only statements that
	 * end it can run, and the catalogs can't be read.
	 */
	if (is_active() &&
		context != PROCESS_UTILITY_SUBCOMMAND &&
		!IsAbortedTransactionBlockState() &&
		!(IsA(parsetree, ExecuteStmt) &&
		  has_only_plain_arguments((ExecuteStmt *) parsetree)) &&
		!IsA(parsetree, PrepareStmt) &&
		!IsA(parsetree, DeallocateStmt))
	{
		Statement	statement = {queryString, pstmt->stmt_location,
		pstmt->stmt_len};
		uint8		digest[FW_DIGEST_LEN];
		uint32		risks;
		bool		known = fw_fingerprint_utility(parsetree,
												   statement_text(&statement),
												   digest, &risks);

		statement.utility = parsetree;
		statement.ddl = GetCommandLogLevel(parsetree) == LOGSTMT_DDL;
		check_statement(FW_KIND_UTILITY, known ? digest : NULL, risks,
						&statement, &record);
	}

	{
		bool		save = explaining_missed;

		explaining_missed = record.missed && IsA(parsetree, ExplainStmt);
		PG_TRY();
		{
			if (prev_ProcessUtility)
				prev_ProcessUtility(pstmt, queryString, readOnlyTree, context,
									params, queryEnv, dest, qc);
			else
				standard_ProcessUtility(pstmt, queryString, readOnlyTree,
										context, params, queryEnv, dest, qc);
		}
		PG_FINALLY();
		{
			explaining_missed = save;
		}
		PG_END_TRY();
	}

	remember(&record);
}

static void
fw_shmem_request(void)
{
	if (prev_shmem_request_hook)
		prev_shmem_request_hook();
	fw_store_shmem_request();
}

static void
fw_shmem_startup(void)
{
	if (prev_shmem_startup_hook)
		prev_shmem_startup_hook();
	fw_store_shmem_startup();
}

/*
 * Plans made while disabled carry no digest, and the sensitive functions change
 * what a digest is.  Plan again after either setting changes.
 */
static void
assign_mode(int newval, void *extra)
{
	if (newval != fw_mode)
		ResetPlanCache();
}

/* Plans made while off carry no digest, so plan again. */
static void
assign_emergency_off(bool newval, void *extra)
{
	if (newval != fw_emergency_off)
		ResetPlanCache();
}

static void
assign_sensitive_functions(const char *newval, void *extra)
{
	if (fw_sensitive_functions && strcmp(newval, fw_sensitive_functions) != 0)
	{
		fw_forget_names();		/* which calls are sensitive is kept too */
		ResetPlanCache();
	}
}

static bool
check_sensitive_functions(char **newval, void **extra, GucSource source)
{
	char	   *names = pstrdup(*newval);
	List	   *list;
	bool		ok = SplitIdentifierString(names, ',', &list);

	pfree(names);
	if (!ok)
		GUC_check_errdetail("Expected a comma-separated list of function names.");
	return ok;
}

/* The names of the checks that block in guard mode, in this session. */
char *
fw_blocking_checks(void)
{
	return fw_risk_list(guard_mask());
}

/* A mistyped name must not stop the server, but must not go unnoticed. */
static bool
check_guard_checks(char **newval, void **extra, GucSource source)
{
	char	   *names = pstrdup(*newval);
	List	   *list;
	ListCell   *lc;

	if (!SplitIdentifierString(names, ',', &list))
	{
		GUC_check_errdetail("Expected a comma-separated list of check names.");
		return false;
	}
	/* tell who sets it, not each client it is set for: guard_mask() logs those */
	if (source <= PGC_S_INTERACTIVE || !IsUnderPostmaster || IsParallelWorker())
	{
		pfree(names);
		return true;
	}
	(void) fw_rules();
	foreach(lc, list)
		if (fw_risk_flag(lfirst(lc)) == 0)
			ereport(WARNING,
					(errmsg("sql_firewall has no check named \"%s\"",
							(char *) lfirst(lc)),
					 errdetail("Without it, guard blocks every statement that has no rule.")));
	pfree(names);
	return true;
}

/* The name has to fit where a database name goes in a rule. */
static bool
check_rule_set(char **newval, void **extra, GucSource source)
{
	if (strlen(*newval) >= NAMEDATALEN)
	{
		GUC_check_errdetail("A rule set name is at most %d bytes long.",
							NAMEDATALEN - 1);
		return false;
	}
	return true;
}

void
_PG_init(void)
{
	/*
	 * Shared memory requires shared_preload_libraries.  Without it, stay
	 * inactive; the SQL functions report an error.
	 */
	if (!process_shared_preload_libraries_in_progress)
		return;

	DefineCustomBoolVariable("sql_firewall.log_decisions",
							 "Logs every check, with the statement's digest.",
							 NULL, &fw_log_decisions, false,
							 PGC_SUSET, 0, NULL, NULL, NULL);

	DefineCustomIntVariable("sql_firewall.max",
							"Sets the maximum number of rules.",
							NULL, &fw_max_rules,
							5000, 100, INT_MAX / 2,
							PGC_POSTMASTER, 0, NULL, NULL, NULL);
	DefineCustomIntVariable("sql_firewall.query_size",
							"Sets the number of bytes of query text kept per rule.",
							NULL, &fw_query_size,
							1024, 100, 1024 * 1024,
							PGC_POSTMASTER, GUC_UNIT_BYTE, NULL, NULL, NULL);
	DefineCustomEnumVariable("sql_firewall.firewall",
							 "Sets the SQL firewall mode.",
							 NULL, &fw_mode,
							 FW_MODE_DISABLED, mode_options,
							 PGC_SUSET, 0, NULL, assign_mode, NULL);

	/* from the configuration file only, so no role setting can override it */
	DefineCustomBoolVariable("sql_firewall.emergency_off",
							 "Stops all checking, whatever the mode of a role or session.",
							 NULL, &fw_emergency_off, false,
							 PGC_SIGHUP, 0, NULL, assign_emergency_off, NULL);
	DefineCustomStringVariable("sql_firewall.sensitive_functions",
							   "Statements calling these functions are matched with their constants.",
							   NULL, &fw_sensitive_functions,
							   DEFAULT_SENSITIVE_FUNCTIONS,
							   PGC_SIGHUP, GUC_LIST_INPUT,
							   check_sensitive_functions,
							   assign_sensitive_functions, NULL);

	DefineCustomIntVariable("sql_firewall.seal_after_days",
							"Days without a new column until another one counts as unknown.",
							NULL, &fw_seal_after_days,
							14, 0, 3650,
							PGC_SIGHUP, 0, NULL, NULL, NULL);

	DefineCustomStringVariable("sql_firewall.guard_checks",
							   "Checks that block a statement without a rule in guard mode.",
							   NULL, &fw_guard_checks, DEFAULT_GUARD_CHECKS,
							   PGC_SUSET, GUC_LIST_INPUT, check_guard_checks,
							   NULL, NULL);

	DefineCustomStringVariable("sql_firewall.rule_set",
							   "Sets the shared rule set of a role or database.",
							   "Empty, each database and role has rules of its own.",
							   &fw_rule_set, "",
							   PGC_SUSET, 0, check_rule_set, NULL, NULL);

	DefineCustomStringVariable("sql_firewall.database",
							   "Sets the database that holds the rules.",
							   NULL, &fw_database, "postgres",
							   PGC_POSTMASTER, 0, NULL, NULL, NULL);

	fw_deny_init();
	/*
	 * pg_upgrade drops and recreates databases, which a worker connected to
	 * one would prevent, and it must not have its statements checked.
	 */
	if (!IsBinaryUpgrade)
		fw_workers_init();
	MarkGUCPrefixReserved("sql_firewall");

	prev_shmem_request_hook = shmem_request_hook;
	shmem_request_hook = fw_shmem_request;
	prev_shmem_startup_hook = shmem_startup_hook;
	shmem_startup_hook = fw_shmem_startup;
	prev_planner = planner_hook;
	planner_hook = fw_planner;
	prev_ExecutorStart = ExecutorStart_hook;
	ExecutorStart_hook = fw_ExecutorStart;
	prev_ProcessUtility = ProcessUtility_hook;
	ProcessUtility_hook = fw_ProcessUtility;
}
