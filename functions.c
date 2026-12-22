/*-------------------------------------------------------------------------
 *
 * functions.c
 *		SQL-callable functions.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "fmgr.h"
#include "funcapi.h"
#include "mb/pg_wchar.h"
#include "miscadmin.h"
#include "utils/builtins.h"
#include "utils/tuplestore.h"
#if PG_VERSION_NUM >= 160000
#include "varatt.h"
#endif

#include "sql_firewall.h"

#define RULES_COLS 7

PG_FUNCTION_INFO_V1(sql_firewall_rules);
PG_FUNCTION_INFO_V1(sql_firewall_approve);
PG_FUNCTION_INFO_V1(sql_firewall_delete);
PG_FUNCTION_INFO_V1(sql_firewall_reset);
PG_FUNCTION_INFO_V1(sql_firewall_stat_warning_count);
PG_FUNCTION_INFO_V1(sql_firewall_stat_error_count);
PG_FUNCTION_INFO_V1(sql_firewall_stat_reset);

typedef struct RulesState
{
	ReturnSetInfo *rsinfo;
	bool		showtext;
	bool		is_superuser;
	char	   *rolename;
} RulesState;

static void
require_superuser(const char *function)
{
	fw_require_loaded();

	if (!superuser())
		ereport(ERROR,
				(errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
				 errmsg("must be superuser to use %s", function),
				 errdetail("The current role is \"%s\".",
						   GetUserNameFromId(GetUserId(), false))));
}

static void
put_rule(FwEntry *entry, void *arg)
{
	RulesState *state = arg;
	Datum		values[RULES_COLS] = {0};
	bool		nulls[RULES_COLS] = {false};
	bool		visible = state->is_superuser ||
		strcmp(NameStr(entry->key.rolename), state->rolename) == 0;

	values[0] = NameGetDatum(&entry->key.dbname);
	values[1] = NameGetDatum(&entry->key.rolename);
	values[2] = CStringGetTextDatum(entry->key.kind == FW_KIND_UTILITY ?
									"utility" : "query");
	if (visible)
	{
		bytea	   *digest = palloc(VARHDRSZ + FW_DIGEST_LEN);

		SET_VARSIZE(digest, VARHDRSZ + FW_DIGEST_LEN);
		memcpy(VARDATA(digest), entry->key.digest, FW_DIGEST_LEN);
		values[3] = PointerGetDatum(digest);
	}
	else
		nulls[3] = true;
	values[4] = CStringGetTextDatum(entry->approved ? "approved" : "pending");

	if (!state->showtext)
		nulls[5] = true;
	else if (!visible)
		values[5] = CStringGetTextDatum("<insufficient privilege>");
	else
		values[5] = CStringGetTextDatum(pg_any_to_server(entry->query,
														 strlen(entry->query),
														 entry->encoding));

	values[6] = Int64GetDatum((int64) pg_atomic_read_u64(&entry->calls));

	tuplestore_putvalues(state->rsinfo->setResult, state->rsinfo->setDesc,
						 values, nulls);
}

Datum
sql_firewall_rules(PG_FUNCTION_ARGS)
{
	RulesState	state;

	fw_require_loaded();
	InitMaterializedSRF(fcinfo, 0);

	state.rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;
	state.showtext = PG_GETARG_BOOL(0);
	state.is_superuser = superuser();
	state.rolename = GetUserNameFromId(GetUserId(), false);
	fw_store_foreach(put_rule, &state);

	return (Datum) 0;
}

/* The key named by (database, role, digest) arguments, with kind zero. */
static void
key_from_arguments(FunctionCallInfo fcinfo, FwKey *key)
{
	bytea	   *digest = PG_GETARG_BYTEA_PP(2);

	if (VARSIZE_ANY_EXHDR(digest) != FW_DIGEST_LEN)
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("digest must be %d bytes, not %d", FW_DIGEST_LEN,
						(int) VARSIZE_ANY_EXHDR(digest)),
				 errhint("Copy it from the digest column of sql_firewall.sql_firewall_statements.")));

	memset(key, 0, sizeof(*key));
	namestrcpy(&key->dbname, NameStr(*PG_GETARG_NAME(0)));
	namestrcpy(&key->rolename, NameStr(*PG_GETARG_NAME(1)));
	memcpy(key->digest, VARDATA_ANY(digest), FW_DIGEST_LEN);
}

/* Approve a pending rule.  Returns false if it already was. */
Datum
sql_firewall_approve(PG_FUNCTION_ARGS)
{
	FwKey		key;

	require_superuser("sql_firewall_approve");
	key_from_arguments(fcinfo, &key);

	for (key.kind = FW_KIND_QUERY; key.kind <= FW_KIND_UTILITY; key.kind++)
	{
		bool		approved;
		char	   *query;
		int			encoding;

		if (!fw_store_find(&key, &approved, &query, &encoding))
			continue;
		if (approved)
			PG_RETURN_BOOL(false);
		if (!fw_change_rules(FW_CHANGE_ADD, &key, query, encoding))
			ereport(ERROR,
					(errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED),
					 errmsg("sql_firewall cannot hold more than %d rules",
							fw_max_rules),
					 errhint("Raise sql_firewall.max and restart, or delete unused rules.")));
		PG_RETURN_BOOL(true);
	}

	ereport(ERROR,
			(errcode(ERRCODE_NO_DATA_FOUND),
			 errmsg("sql_firewall has no rule with that digest for role \"%s\" in database \"%s\"",
					NameStr(key.rolename), NameStr(key.dbname)),
			 errhint("Pending rules are lost on restart; run the statement again.")));
	PG_RETURN_BOOL(false);
}

/* Delete a rule, approved or pending.  Returns false if there was none. */
Datum
sql_firewall_delete(PG_FUNCTION_ARGS)
{
	FwKey		key;
	bool		deleted = false;

	require_superuser("sql_firewall_delete");
	key_from_arguments(fcinfo, &key);

	for (key.kind = FW_KIND_QUERY; key.kind <= FW_KIND_UTILITY; key.kind++)
	{
		bool		approved;

		if (!fw_store_find(&key, &approved, NULL, NULL))
			continue;
		if (approved)
			(void) fw_change_rules(FW_CHANGE_DELETE, &key, NULL, 0);
		else
			fw_store_remove_pending(&key);
		deleted = true;
	}

	PG_RETURN_BOOL(deleted);
}

Datum
sql_firewall_reset(PG_FUNCTION_ARGS)
{
	require_superuser("sql_firewall_reset");
	(void) fw_change_rules(FW_CHANGE_CLEAR, NULL, NULL, 0);
	fw_store_remove_pending(NULL);
	PG_RETURN_VOID();
}

Datum
sql_firewall_stat_warning_count(PG_FUNCTION_ARGS)
{
	fw_require_loaded();
	PG_RETURN_INT64((int64) fw_warning_count());
}

Datum
sql_firewall_stat_error_count(PG_FUNCTION_ARGS)
{
	fw_require_loaded();
	PG_RETURN_INT64((int64) fw_error_count());
}

Datum
sql_firewall_stat_reset(PG_FUNCTION_ARGS)
{
	fw_require_loaded();
	fw_reset_counts();
	PG_RETURN_VOID();
}
