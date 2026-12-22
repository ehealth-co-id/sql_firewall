/*-------------------------------------------------------------------------
 *
 * functions.c
 *		SQL-callable functions.
 *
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

#define STATEMENTS_COLS 6

PG_FUNCTION_INFO_V1(sql_firewall_statements);
PG_FUNCTION_INFO_V1(sql_firewall_add_rule);
PG_FUNCTION_INFO_V1(sql_firewall_save_rules);
PG_FUNCTION_INFO_V1(sql_firewall_reset);
PG_FUNCTION_INFO_V1(sql_firewall_stat_warning_count);
PG_FUNCTION_INFO_V1(sql_firewall_stat_error_count);
PG_FUNCTION_INFO_V1(sql_firewall_stat_reset);

typedef struct StatementsState
{
	ReturnSetInfo *rsinfo;
	bool		showtext;
	bool		is_superuser;
	Oid			userid;
} StatementsState;

/* Changing rules is for superusers, with the firewall disabled. */
static void
require_rule_admin(const char *function)
{
	fw_require_loaded();

	if (!superuser())
		ereport(ERROR,
				(errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
				 errmsg("must be superuser to use %s", function)));

	if (fw_mode != FW_MODE_DISABLED)
		ereport(ERROR,
				(errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
				 errmsg("%s() is available only under the disable mode",
						function)));
}

static void
put_statement(FwEntry *entry, void *arg)
{
	StatementsState *state = arg;
	Datum		values[STATEMENTS_COLS] = {0};
	bool		nulls[STATEMENTS_COLS] = {false};
	bool		visible = state->is_superuser ||
		entry->key.userid == state->userid;

	values[0] = ObjectIdGetDatum(entry->key.userid);
	values[1] = ObjectIdGetDatum(entry->key.dbid);
	values[2] = BoolGetDatum(entry->key.kind == FW_KIND_UTILITY);
	if (visible)
	{
		bytea	   *digest = palloc(VARHDRSZ + FW_DIGEST_LEN);

		SET_VARSIZE(digest, VARHDRSZ + FW_DIGEST_LEN);
		memcpy(VARDATA(digest), entry->key.digest, FW_DIGEST_LEN);
		values[3] = PointerGetDatum(digest);
	}
	else
		nulls[3] = true;

	if (!state->showtext)
		nulls[4] = true;
	else if (!visible)
		values[4] = CStringGetTextDatum("<insufficient privilege>");
	else
		values[4] = CStringGetTextDatum(pg_any_to_server(entry->query,
														 strlen(entry->query),
														 entry->encoding));

	values[5] = Int64GetDatum((int64) pg_atomic_read_u64(&entry->calls));

	tuplestore_putvalues(state->rsinfo->setResult, state->rsinfo->setDesc,
						 values, nulls);
}

Datum
sql_firewall_statements(PG_FUNCTION_ARGS)
{
	StatementsState state;

	fw_require_loaded();
	InitMaterializedSRF(fcinfo, 0);

	state.rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;
	state.showtext = PG_GETARG_BOOL(0);
	state.is_superuser = superuser();
	state.userid = GetUserId();
	fw_store_foreach(put_statement, &state);

	return (Datum) 0;
}

/* Restore one exported rule. */
Datum
sql_firewall_add_rule(PG_FUNCTION_ARGS)
{
	FwKey		key;
	bytea	   *digest = PG_GETARG_BYTEA_PP(3);
	int64		calls = PG_GETARG_INT64(5);

	require_rule_admin("sql_firewall_add_rule");

	if (calls < 0)
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("calls must not be negative")));
	if (VARSIZE_ANY_EXHDR(digest) != FW_DIGEST_LEN)
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("digest must be %d bytes", FW_DIGEST_LEN)));

	fw_key_init(&key, PG_GETARG_OID(0), PG_GETARG_OID(1),
				PG_GETARG_BOOL(2) ? FW_KIND_UTILITY : FW_KIND_QUERY,
				(const uint8 *) VARDATA_ANY(digest));

	PG_RETURN_BOOL(fw_store_add(&key,
								text_to_cstring(PG_GETARG_TEXT_PP(4)),
								GetDatabaseEncoding(), calls));
}

Datum
sql_firewall_save_rules(PG_FUNCTION_ARGS)
{
	fw_require_loaded();
	if (!superuser())
		ereport(ERROR,
				(errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
				 errmsg("must be superuser to use sql_firewall_save_rules")));
	fw_store_save();
	PG_RETURN_VOID();
}

Datum
sql_firewall_reset(PG_FUNCTION_ARGS)
{
	require_rule_admin("sql_firewall_reset");
	fw_store_reset();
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
