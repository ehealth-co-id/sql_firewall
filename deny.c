/*-------------------------------------------------------------------------
 *
 * deny.c
 *		sql_firewall.denied_functions: functions a session may not run,
 *		whatever rules it has.
 *
 * Two hooks are needed.  Built-in functions are only seen by
 * object_access_hook.  Trigger functions, and SQL functions that would be
 * inlined, are only seen by fmgr_hook; asking for it also stops the inlining.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "access/htup_details.h"
#include "access/xact.h"
#include "catalog/objectaccess.h"
#include "catalog/pg_proc.h"
#include "commands/dbcommands.h"
#include "commands/extension.h"
#include "fmgr.h"
#include "miscadmin.h"
#include "utils/guc.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/regproc.h"
#include "utils/plancache.h"
#include "utils/syscache.h"
#include "utils/varlena.h"

#include "sql_firewall.h"

static char *denied_functions = NULL;

/*
 * The setting, split: names one after another, ended by an empty one.  Built by
 * the check hook, so that installing it cannot fail.
 */
static const char *denied = "";

static object_access_hook_type prev_object_access_hook = NULL;
static needs_fmgr_hook_type prev_needs_fmgr_hook = NULL;
static fmgr_hook_type prev_fmgr_hook = NULL;

static bool
is_active(void)
{
	return denied[0] != '\0' && fw_mode != FW_MODE_DISABLED &&
		!fw_emergency_off && !IsBinaryUpgrade &&
		!creating_extension && !fw_internal;
}

/* Is the function listed, by name or schema.name? */
static bool
is_denied(Oid funcid)
{
	HeapTuple	tuple;
	Form_pg_proc form;
	char	   *schema;
	char	   *qualified;
	bool		result = false;

	tuple = SearchSysCache1(PROCOID, ObjectIdGetDatum(funcid));
	if (!HeapTupleIsValid(tuple))
		return false;
	form = (Form_pg_proc) GETSTRUCT(tuple);
	schema = get_namespace_name(form->pronamespace);
	qualified = psprintf("%s.%s", schema ? schema : "", NameStr(form->proname));

	for (const char *name = denied; *name; name += strlen(name) + 1)
	{
		if (strcmp(name, NameStr(form->proname)) == 0 ||
			strcmp(name, qualified) == 0)
		{
			result = true;
			break;
		}
	}
	ReleaseSysCache(tuple);

	return result;
}

/* Warn or fail.  The client learns which function only from its own call. */
static void
deny(Oid funcid)
{
	static TimestampTz warned_at = 0;
	static Oid	warned_for = InvalidOid;
	bool		permissive = (fw_mode == FW_MODE_PERMISSIVE);

	/* fmgr_hook runs for every row: warn once per statement */
	if (permissive)
	{
		if (warned_for == funcid &&
			warned_at == GetCurrentStatementStartTimestamp())
			return;
		warned_for = funcid;
		warned_at = GetCurrentStatementStartTimestamp();
	}

	fw_violation("Prohibited function call",
				 psprintf("Function %s (%u) is in sql_firewall.denied_functions for role \"%s\", database \"%s\".",
						  format_procedure_qualified(funcid), funcid,
						  GetUserNameFromId(GetUserId(), false),
						  get_database_name(MyDatabaseId)));
}

static void
fw_object_access(ObjectAccessType access, Oid classId, Oid objectId,
				 int subId, void *arg)
{
	if (prev_object_access_hook)
		prev_object_access_hook(access, classId, objectId, subId, arg);

	if (access == OAT_FUNCTION_EXECUTE && is_active() && is_denied(objectId))
		deny(objectId);
}

static bool
fw_needs_fmgr_hook(Oid funcid)
{
	if (prev_needs_fmgr_hook && prev_needs_fmgr_hook(funcid))
		return true;
	if (!is_active())
		return false;
	/* without catalogs, say yes and decide in the hook */
	return !IsTransactionState() || is_denied(funcid);
}

static void
fw_fmgr(FmgrHookEventType event, FmgrInfo *flinfo, Datum *arg)
{
	if (prev_fmgr_hook)
		prev_fmgr_hook(event, flinfo, arg);

	if (event == FHET_START && is_active() && IsTransactionState() &&
		is_denied(flinfo->fn_oid))
		deny(flinfo->fn_oid);
}

static bool
check_denied(char **newval, void **extra, GucSource source)
{
	char	   *names = pstrdup(*newval);
	List	   *list;
	ListCell   *lc;
	char	   *flat;
	char	   *to;

	if (!SplitIdentifierString(names, ',', &list))
	{
		GUC_check_errdetail("Expected a comma-separated list of function names.");
		return false;
	}
	foreach(lc, list)
		if (*(char *) lfirst(lc) == '\0')
		{
			/* it would end the list early */
			GUC_check_errdetail("A function name is empty.");
			return false;
		}

	/* the names can't take more room than the setting and two terminators */
#if PG_VERSION_NUM >= 160000
	flat = guc_malloc(LOG, strlen(*newval) + 2);
#else
	flat = malloc(strlen(*newval) + 2);
#endif
	if (!flat)
		return false;
	to = flat;
	foreach(lc, list)
	{
		strcpy(to, lfirst(lc));
		to += strlen(to) + 1;
	}
	*to = '\0';
	*extra = flat;

	list_free(list);
	pfree(names);
	return true;
}

/* Must not fail: a list that is half replaced would deny nothing. */
static void
assign_denied(const char *newval, void *extra)
{
	static bool assigned = false;

	denied = extra;

	/* a cached plan may already have inlined a function now listed */
	if (assigned)
		ResetPlanCache();
	assigned = true;
}

void
fw_deny_init(void)
{
	DefineCustomStringVariable("sql_firewall.denied_functions",
							   "Functions that may not be run.",
							   NULL, &denied_functions, "",
							   PGC_SUSET, GUC_LIST_INPUT,
							   check_denied, assign_denied, NULL);

	prev_object_access_hook = object_access_hook;
	object_access_hook = fw_object_access;
	prev_needs_fmgr_hook = needs_fmgr_hook;
	needs_fmgr_hook = fw_needs_fmgr_hook;
	prev_fmgr_hook = fmgr_hook;
	fmgr_hook = fw_fmgr;
}
