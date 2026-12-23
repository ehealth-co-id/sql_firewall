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
#include "access/xlog.h"
#include "catalog/pg_type.h"
#include "commands/dbcommands.h"
#include "executor/spi.h"
#include "funcapi.h"
#include "mb/pg_wchar.h"
#include "miscadmin.h"
#include "utils/array.h"
#include "utils/builtins.h"
#include "utils/date.h"
#include "utils/guc.h"
#include "utils/timestamp.h"
#include "utils/lsyscache.h"
#include "utils/tuplestore.h"
#if PG_VERSION_NUM >= 160000
#include "varatt.h"
#endif

#include "sql_firewall.h"

#define RULES_COLS 7

PG_FUNCTION_INFO_V1(sql_firewall_rules);
PG_FUNCTION_INFO_V1(sql_firewall_approve);
PG_FUNCTION_INFO_V1(sql_firewall_refuse);
PG_FUNCTION_INFO_V1(sql_firewall_delete);
PG_FUNCTION_INFO_V1(sql_firewall_reset);
PG_FUNCTION_INFO_V1(sql_firewall_stat_warning_count);
PG_FUNCTION_INFO_V1(sql_firewall_stat_error_count);
PG_FUNCTION_INFO_V1(sql_firewall_stat_reset);
PG_FUNCTION_INFO_V1(sql_firewall_check_counts);
PG_FUNCTION_INFO_V1(sql_firewall_recent);
PG_FUNCTION_INFO_V1(sql_firewall_status);
PG_FUNCTION_INFO_V1(sql_firewall_templates);
PG_FUNCTION_INFO_V1(sql_firewall_approve_parent);
PG_FUNCTION_INFO_V1(sql_firewall_text);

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
put_rule(const FwKey *key, FwStatus status, const char *query, int encoding,
		 uint64 calls, void *arg)
{
	static const char *const statuses[] = {
		[FW_OBSERVED] = "observed", [FW_PENDING] = "pending",
		[FW_LEARNED] = "learned", [FW_APPROVED] = "approved",
		[FW_REFUSED] = "refused"
	};
	RulesState *state = arg;
	Datum		values[RULES_COLS] = {0};
	bool		nulls[RULES_COLS] = {false};
	bool		visible = state->is_superuser ||
		strcmp(NameStr(key->rolename), state->rolename) == 0;

	/* listed by the view of parents, not here */
	if (key->kind == FW_KIND_PARENT)
		return;

	values[0] = NameGetDatum(&key->dbname);
	values[1] = NameGetDatum(&key->rolename);
	values[2] = CStringGetTextDatum(key->kind == FW_KIND_UTILITY ?
									"utility" : "query");
	if (visible)
	{
		bytea	   *digest = palloc(VARHDRSZ + FW_DIGEST_LEN);

		SET_VARSIZE(digest, VARHDRSZ + FW_DIGEST_LEN);
		memcpy(VARDATA(digest), key->digest, FW_DIGEST_LEN);
		values[3] = PointerGetDatum(digest);
	}
	else
		nulls[3] = true;
	values[4] = CStringGetTextDatum(statuses[status]);

	if (!state->showtext)
		nulls[5] = true;
	else if (!visible)
		values[5] = CStringGetTextDatum("<insufficient privilege>");
	else
		values[5] = CStringGetTextDatum(fw_convert(query, strlen(query), encoding,
												   GetDatabaseEncoding()));

	values[6] = Int64GetDatum((int64) calls);

	tuplestore_putvalues(state->rsinfo->setResult, state->rsinfo->setDesc,
						 values, nulls);
}

/* Like convert_from(), but shows what can't be converted instead of failing. */
Datum
sql_firewall_text(PG_FUNCTION_ARGS)
{
	bytea	   *query = PG_GETARG_BYTEA_PP(0);
	int			encoding = PG_GETARG_INT32(1);

	if (!PG_VALID_BE_ENCODING(encoding))
		encoding = PG_SQL_ASCII;
	PG_RETURN_TEXT_P(cstring_to_text(fw_convert(VARDATA_ANY(query),
												VARSIZE_ANY_EXHDR(query),
												encoding,
												GetDatabaseEncoding())));
}

static void
put_count(const FwCountKey *key, uint64 count, void *arg)
{
	ReturnSetInfo *rsinfo = arg;
	Datum		values[4];
	bool		nulls[4] = {false};

	values[0] = NameGetDatum(&key->dbname);
	values[1] = NameGetDatum(&key->rolename);
	values[2] = CStringGetTextDatum(key->check ? fw_risk_list(key->check) :
									"no_rule");
	values[3] = Int64GetDatum((int64) count);
	tuplestore_putvalues(rsinfo->setResult, rsinfo->setDesc, values, nulls);
}

Datum
sql_firewall_check_counts(PG_FUNCTION_ARGS)
{
	fw_require_loaded();
	InitMaterializedSRF(fcinfo, 0);
	fw_store_foreach_count(put_count, fcinfo->resultinfo);
	return (Datum) 0;
}

Datum
sql_firewall_recent(PG_FUNCTION_ARGS)
{
	ReturnSetInfo *rsinfo;
	FwRecent   *recent;
	int			count;

	fw_require_loaded();
	InitMaterializedSRF(fcinfo, 0);
	rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;
	recent = palloc(FW_MAX_RECENT * sizeof(FwRecent));
	count = fw_store_recent(recent);

	for (int i = 0; i < count; i++)
	{
		const FwRecent *r = &recent[i];
		bytea	   *digest = palloc(VARHDRSZ + FW_DIGEST_LEN);
		char	   *checks = fw_risk_list(r->checks);
		Datum		values[9] = {0};
		bool		nulls[9] = {false};

		SET_VARSIZE(digest, VARHDRSZ + FW_DIGEST_LEN);
		memcpy(VARDATA(digest), r->digest, FW_DIGEST_LEN);
		values[0] = TimestampTzGetDatum(r->at);
		values[1] = NameGetDatum(&r->dbname);
		values[2] = NameGetDatum(&r->rolename);
		values[3] = CStringGetTextDatum(r->kind == FW_KIND_UTILITY ?
										"utility" : "query");
		values[4] = BoolGetDatum(r->blocked);
		values[5] = CStringGetTextDatum(r->reason);
		if (checks)
			values[6] = CStringGetTextDatum(checks);
		else
			nulls[6] = true;
		values[7] = CStringGetTextDatum(fw_convert(r->query, strlen(r->query), r->encoding,
												   GetDatabaseEncoding()));
		values[8] = PointerGetDatum(digest);
		tuplestore_putvalues(rsinfo->setResult, rsinfo->setDesc, values,
							 nulls);
	}
	return (Datum) 0;
}

/* One row: is anything protected, and by what? */
Datum
sql_firewall_status(PG_FUNCTION_ARGS)
{
	TupleDesc	desc;
	FwStats		stats;
	char	   *checks;
	Datum		values[11] = {0};
	bool		nulls[11] = {false};

	fw_require_loaded();
	if (get_call_result_type(fcinfo, NULL, &desc) != TYPEFUNC_COMPOSITE)
		elog(ERROR, "return type must be a row type");
	fw_store_stats(&stats);
	checks = fw_blocking_checks();

	values[0] = BoolGetDatum(fw_emergency_off);
	values[1] = CStringGetTextDatum(GetConfigOption("sql_firewall.firewall",
													false, false));
	if (checks)
		values[2] = CStringGetTextDatum(checks);
	else
		nulls[2] = true;
	values[3] = BoolGetDatum(stats.synced != 0 &&
							 !TimestampDifferenceExceeds(stats.synced,
														 GetCurrentTimestamp(),
														 FW_MAX_STALE));
	if (stats.synced)
		values[4] = TimestampTzGetDatum(stats.synced);
	else
		nulls[4] = true;
	values[5] = Int32GetDatum(stats.approved);
	values[6] = Int32GetDatum(stats.refused);
	values[7] = Int32GetDatum(stats.unsaved);
	values[8] = Int32GetDatum(stats.noted);
	values[9] = Int32GetDatum(stats.objects);
	values[10] = Int32GetDatum(stats.columns);
	PG_RETURN_DATUM(HeapTupleGetDatum(heap_form_tuple(desc, values, nulls)));
}

static int
compare_members(const void *a, const void *b)
{
	const FwMember *x = a;
	const FwMember *y = b;
	int			cmp = memcmp(&x->key, &y->key, offsetof(FwKey, kind));

	return cmp != 0 ? cmp : memcmp(x->split.base, y->split.base,
								   FW_DIGEST_LEN);
}

static Datum
bytes(const uint8 *data)
{
	bytea	   *result = palloc(VARHDRSZ + FW_DIGEST_LEN);

	SET_VARSIZE(result, VARHDRSZ + FW_DIGEST_LEN);
	memcpy(VARDATA(result), data, FW_DIGEST_LEN);
	return PointerGetDatum(result);
}

/* One row for each owner and base that has more than one rule. */
Datum
sql_firewall_templates(PG_FUNCTION_ARGS)
{
	ReturnSetInfo *rsinfo;
	FwMember   *members;
	int			limit;
	int			count;
	bool		any_refused;

	fw_require_loaded();
	InitMaterializedSRF(fcinfo, 0);
	rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;
	limit = fw_max_rules + FW_MAX_REFUSED;
	members = palloc_extended((Size) limit * sizeof(FwMember), MCXT_ALLOC_HUGE);
	count = fw_store_members(NULL, NULL, members, limit, &any_refused);
	qsort(members, count, sizeof(FwMember), compare_members);

	for (int first = 0, next; first < count; first = next)
	{
		FwTemplateInfo info;
		Datum		values[11];
		bool		nulls[11] = {false};
		Datum		core[FW_MAX_FILTERS];
		Datum	   *digests;
		int			n;
		int			size;

		for (next = first + 1; next < count &&
			 compare_members(&members[first], &members[next]) == 0; next++)
			;
		n = next - first;
		if (n < 2)
			continue;
		/* as when matching, a group over the cap is not judged by a part */
		size = Min(n, FW_MAX_GROUP);
		for (int i = size; i < n; i++)
			if (members[first + i].refused)
				members[first].refused = true;
		fw_template_describe(&members[first], size, &info);
		digests = palloc(size * sizeof(Datum));
		for (int i = 0; i < size; i++)
			digests[i] = bytes(members[first + i].key.digest);

		values[0] = NameGetDatum(&members[first].key.dbname);
		values[1] = NameGetDatum(&members[first].key.rolename);
		values[2] = bytes(members[first].split.base);
		values[3] = Int32GetDatum(info.rules);
		values[4] = Int32GetDatum(info.core.nfilters);
		for (int i = 0; i < info.core.nfilters; i++)
			core[i] = bytes(info.core.filters[i]);
		values[5] = PointerGetDatum(construct_array(core, info.core.nfilters,
													BYTEAOID, -1, false,
													TYPALIGN_INT));
		values[6] = Int32GetDatum(info.confirmations);
		if (info.confirmations >= 2 && n < FW_MAX_GROUP)
			values[7] = DateADTGetDatum(info.confirmed_day);
		else
			nulls[7] = true;
		values[8] = CStringGetTextDatum(info.refused ? "refused" :
										n >= FW_MAX_GROUP ? "too many rules" :
										info.rules < 2 ? "flagged" :
										info.core.nfilters == 0 ? "no shared filter" :
										info.confirmations < 2 ?
										psprintf("unconfirmed, %d of 2",
												 info.confirmations) :
										"confirmed");
		values[9] = BoolGetDatum(info.parent && !info.refused &&
								 n < FW_MAX_GROUP);
		values[10] = PointerGetDatum(construct_array(digests, size, BYTEAOID,
													-1, false, TYPALIGN_INT));
		tuplestore_putvalues(rsinfo->setResult, rsinfo->setDesc, values,
							 nulls);
	}
	return (Datum) 0;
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

/*
 * Changes are ordinary writes to the rule table, so they commit, roll back and
 * replicate like any other.
 */
static void
require_writable(const char *function)
{
	require_superuser(function);

	if (RecoveryInProgress())
		ereport(ERROR,
				(errcode(ERRCODE_READ_ONLY_SQL_TRANSACTION),
				 errmsg("sql_firewall cannot change approved rules on a standby"),
				 errhint("Run it on the primary; the change is replicated here.")));
	if (strcmp(get_database_name(MyDatabaseId), fw_database) != 0)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("%s must run in database \"%s\", which holds the rules",
						function, fw_database)));
}

/*
 * Run a statement on the rule table, which the firewall does not check.
 * Returns the number of rows.
 */
static uint64
run_with_nulls(const char *sql, int nargs, Oid *types, Datum *values,
			   const char *nulls)
{
	uint64		rows = 0;
	bool		save = fw_internal;

	fw_internal = true;
	PG_TRY();
	{
		SPI_connect();
		if (SPI_execute_with_args(sql, nargs, types, values, nulls, false, 0) < 0)
			elog(ERROR, "sql_firewall could not change the rules");
		rows = SPI_processed;
		SPI_finish();
	}
	PG_FINALLY();
	{
		fw_internal = save;
	}
	PG_END_TRY();

	return rows;
}

static uint64
run(const char *sql, int nargs, Oid *types, Datum *values)
{
	return run_with_nulls(sql, nargs, types, values, NULL);
}

/* Keep the saver from inserting what is about to be forgotten. */
static void
lock_rules(void)
{
	(void) run("LOCK TABLE sql_firewall.statements IN SHARE ROW EXCLUSIVE MODE",
			   0, NULL, NULL);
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

/* What an approved statement uses is known to its database and role. */
static void
learn_uses(Oid *types, Datum *values)
{
	(void) run("INSERT INTO sql_firewall.objects "
			   "SELECT dbname, rolename, split_part(u, ' ', 1), "
			   "substr(u, strpos(u, ' ') + 1) "
			   "FROM sql_firewall.statements, unnest(uses) u "
			   "WHERE dbname = $1 AND rolename = $2 AND kind = $3 "
			   "AND digest = $4 AND fingerprint_version = $5 "
			   "AND pg_version = $6 ON CONFLICT DO NOTHING",
			   6, types, values);
}

/*
 * A person's decision, "approved" or "refused", about a statement seen before.
 * Returns false if it was decided so already.
 */
static bool
decide(FunctionCallInfo fcinfo, const char *function, const char *status)
{
	FwKey		key;
	bool		known = false;
	bool		changed = false;
	bool		approving = strcmp(status, "approved") == 0;

	require_writable(function);
	key_from_arguments(fcinfo, &key);

	for (key.kind = FW_KIND_QUERY; key.kind <= FW_KIND_UTILITY; key.kind++)
	{
		Oid			types[15] = {NAMEOID, NAMEOID, INT4OID, BYTEAOID, INT4OID,
		INT4OID, INT4OID, BYTEAOID, TEXTOID, TEXTARRAYOID, BOOLOID, TEXTOID,
		BYTEAOID, BYTEAARRAYOID, TEXTOID};
		Datum		values[15];
		char		nulls[16] = "               ";
		FwSplit		split;
		char	   *query;
		int			encoding;
		uint32		checks;
		char		uses[FW_USES_LEN];
		bool		here;
		bool		there;

		values[0] = NameGetDatum(&key.dbname);
		values[1] = NameGetDatum(&key.rolename);
		values[2] = Int32GetDatum(key.kind);
		values[3] = PG_GETARG_DATUM(2);
		values[4] = Int32GetDatum(FW_ENCODING_VERSION);
		values[5] = Int32GetDatum(PG_VERSION_NUM / 10000);

		/* one seen before a restart is only in the table */
		here = fw_store_find(&key, &query, &encoding, &checks, uses, &split);
		there = run("SELECT FROM sql_firewall.statements "
					"WHERE dbname = $1 AND rolename = $2 AND kind = $3 "
					"AND digest = $4 AND fingerprint_version = $5 "
					"AND pg_version = $6", 6, types, values) > 0;
		if (!here && !there)
			continue;
		known = true;
		if (approving && !fw_store_has_room(&key))
			ereport(ERROR,
					(errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED),
					 errmsg("sql_firewall cannot hold more than %d rules",
							fw_max_rules),
					 errhint("Raise sql_firewall.max and restart, or delete unused rules.")));
		if (here)
		{
			char	   *names = fw_risk_list(checks);
			char	   *traits = fw_trait_list(checks);
			bool		complete;

			values[6] = Int32GetDatum(encoding);
			values[7] = PointerGetDatum(cstring_to_text(query));
			if (names)
				values[8] = CStringGetTextDatum(names);
			else
				nulls[8] = 'n';
			values[9] = fw_uses_array(uses, &complete);
			values[10] = BoolGetDatum(complete);
			if (traits)
				values[11] = CStringGetTextDatum(traits);
			else
				nulls[11] = 'n';
			if (split.split)
				values[12] = fw_split_base(&split);
			else
				nulls[12] = 'n';
			values[13] = fw_split_filters(&split);
			values[14] = CStringGetTextDatum(status);
			if (run_with_nulls("INSERT INTO sql_firewall.statements AS s "
							   "(dbname, rolename, kind, digest, "
							   "fingerprint_version, pg_version, encoding, "
							   "query, status, checks, uses, decided_by, decided_at, "
							   "uses_complete, traits, base, filters) "
							   "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $15, "
							   "coalesce(pg_catalog.string_to_array($9, ', '), '{}'), "
							   "$10, current_user, pg_catalog.now(), $11, "
							   "coalesce(pg_catalog.string_to_array($12, ', '), '{}'), "
							   "$13, $14) "
							   "ON CONFLICT (dbname, rolename, kind, digest, "
							   "fingerprint_version, pg_version) DO UPDATE SET "
							   "status = $15, decided_by = current_user, "
							   "decided_at = pg_catalog.now() "
							   "WHERE s.status <> $15",
							   15, types, values, nulls) > 0)
				changed = true;
		}
		else
		{
			Oid			update_types[7] = {NAMEOID, NAMEOID, INT4OID, BYTEAOID,
			INT4OID, INT4OID, TEXTOID};
			Datum		update_values[7];

			memcpy(update_values, values, 6 * sizeof(Datum));
			update_values[6] = CStringGetTextDatum(status);
			changed = run("UPDATE sql_firewall.statements SET status = $7, "
						  "decided_by = current_user, "
						  "decided_at = pg_catalog.now() "
						  "WHERE dbname = $1 AND rolename = $2 AND kind = $3 "
						  "AND digest = $4 AND fingerprint_version = $5 "
						  "AND pg_version = $6 AND status <> $7",
						  7, update_types, update_values) > 0;
		}
		if (changed && approving)
			learn_uses(types, values);
		break;
	}

	if (!known)
		ereport(ERROR,
				(errcode(ERRCODE_NO_DATA_FOUND),
				 errmsg("sql_firewall has no statement with that digest for role \"%s\" in database \"%s\"",
						NameStr(key.rolename), NameStr(key.dbname)),
				 errhint("Run the statement again.")));
	return changed;
}

/* Approve a statement seen before.  Returns false if it already was. */
Datum
sql_firewall_approve(PG_FUNCTION_ARGS)
{
	PG_RETURN_BOOL(decide(fcinfo, "sql_firewall_approve", "approved"));
}

/* Refuse one, which is then never allowed nor learned. */
Datum
sql_firewall_refuse(PG_FUNCTION_ARGS)
{
	PG_RETURN_BOOL(decide(fcinfo, "sql_firewall_refuse", "refused"));
}

/*
 * Approve the core of a template alone: exactly its base with exactly those
 * filters.  Returns false if it already was.
 */
Datum
sql_firewall_approve_parent(PG_FUNCTION_ARGS)
{
	FwKey		key;
	FwMember   *members;
	FwTemplateInfo info;
	Oid			types[6] = {NAMEOID, NAMEOID, BYTEAOID, BYTEAARRAYOID, INT4OID,
	INT4OID};
	Datum		values[6];
	Datum		filters[FW_MAX_FILTERS];
	int			count;
	bool		refused;
	Datum	   *shown;
	bool	   *shown_null;
	int			shown_count;
	bool		same;

	require_writable("sql_firewall_approve_parent");
	key_from_arguments(fcinfo, &key);
	members = palloc(FW_MAX_GROUP * sizeof(FwMember));
	/* the third argument is the base */
	count = fw_store_members(&key, key.digest, members, FW_MAX_GROUP,
							 &refused);
	fw_template_describe(members, count, &info);
	if (!info.parent || refused || count >= FW_MAX_GROUP)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("sql_firewall proposes no parent for that base"),
				 errdetail("It takes 3 approved rules that share a filter and have no other in common, and none refused."),
				 errhint("See sql_firewall.templates.")));

	/* what is approved must be what was looked at */
	deconstruct_array(PG_GETARG_ARRAYTYPE_P(3), BYTEAOID, -1, false,
					  TYPALIGN_INT, &shown, &shown_null, &shown_count);
	same = shown_count == info.core.nfilters;
	for (int i = 0; same && i < shown_count; i++)
	{
		bytea	   *filter = shown_null[i] ? NULL : DatumGetByteaPP(shown[i]);

		same = filter && VARSIZE_ANY_EXHDR(filter) == FW_DIGEST_LEN &&
			memcmp(VARDATA_ANY(filter), info.core.filters[i],
				   FW_DIGEST_LEN) == 0;
	}
	if (!same)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("the shared filters are not the ones given"),
				 errhint("Look at sql_firewall.templates again.")));

	for (int i = 0; i < info.core.nfilters; i++)
	{
		bytea	   *filter = palloc(VARHDRSZ + FW_DIGEST_LEN);

		SET_VARSIZE(filter, VARHDRSZ + FW_DIGEST_LEN);
		memcpy(VARDATA(filter), info.core.filters[i], FW_DIGEST_LEN);
		filters[i] = PointerGetDatum(filter);
	}
	values[0] = NameGetDatum(&key.dbname);
	values[1] = NameGetDatum(&key.rolename);
	values[2] = PG_GETARG_DATUM(2);
	values[3] = PointerGetDatum(construct_array(filters, info.core.nfilters,
												BYTEAOID, -1, false,
												TYPALIGN_INT));
	values[4] = Int32GetDatum(FW_ENCODING_VERSION);
	values[5] = Int32GetDatum(PG_VERSION_NUM / 10000);
	PG_RETURN_BOOL(run("INSERT INTO sql_firewall.parents (dbname, rolename, "
					   "base, filters, fingerprint_version, pg_version, decided_by) "
					   "VALUES ($1, $2, $3, $4, $5, $6, current_user) "
					   "ON CONFLICT DO NOTHING", 6, types, values) > 0);
}

/* Delete a rule of any status.  Returns false if there was none. */
Datum
sql_firewall_delete(PG_FUNCTION_ARGS)
{
	FwKey		key;
	Oid			types[3] = {NAMEOID, NAMEOID, BYTEAOID};
	Datum		values[3];
	bool		deleted = false;

	require_writable("sql_firewall_delete");
	key_from_arguments(fcinfo, &key);

	lock_rules();
	for (key.kind = FW_KIND_QUERY; key.kind <= FW_KIND_UTILITY; key.kind++)
		if (fw_store_forget(&key))
			deleted = true;

	values[0] = NameGetDatum(&key.dbname);
	values[1] = NameGetDatum(&key.rolename);
	values[2] = PG_GETARG_DATUM(2);
	if (run("DELETE FROM sql_firewall.statements "
			"WHERE dbname = $1 AND rolename = $2 AND digest = $3",
			3, types, values) > 0)
		deleted = true;

	PG_RETURN_BOOL(deleted);
}

Datum
sql_firewall_reset(PG_FUNCTION_ARGS)
{
	require_writable("sql_firewall_reset");

	lock_rules();
	(void) run("LOCK TABLE sql_firewall.objects IN SHARE ROW EXCLUSIVE MODE",
			   0, NULL, NULL);
	(void) fw_store_forget(NULL);
	fw_store_forget_objects();
	(void) run("DELETE FROM sql_firewall.statements", 0, NULL, NULL);
	(void) run("DELETE FROM sql_firewall.objects", 0, NULL, NULL);
	(void) run("DELETE FROM sql_firewall.parents", 0, NULL, NULL);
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
