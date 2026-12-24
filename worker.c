/*-------------------------------------------------------------------------
 *
 * worker.c
 *		The background workers between the rule table and shared memory.
 *
 * The loader copies the table into shared memory, and the saver inserts learned
 * rules.  They are separate so that a save that fails or blocks can't stop the
 * loading.  The loader only reads, so writers can hardly hold it up.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "access/xact.h"
#include "catalog/namespace.h"
#include "catalog/pg_type.h"
#include "commands/extension.h"
#include "commands/trigger.h"
#include "executor/spi.h"
#include "fmgr.h"
#include "mb/pg_wchar.h"
#include "miscadmin.h"
#include "pgstat.h"
#include "postmaster/bgworker.h"
#include "postmaster/interrupt.h"
#include "storage/latch.h"
#include "tcop/tcopprot.h"
#include "utils/array.h"
#include "utils/builtins.h"
#include "utils/guc.h"
#include "utils/inval.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/rel.h"
#include "utils/snapmgr.h"
#include "utils/timestamp.h"
#if PG_VERSION_NUM >= 160000
#include "varatt.h"
#endif

#include "sql_firewall.h"

#define SAVE_BATCH	100

PGDLLEXPORT void fw_loader_main(Datum arg);
PGDLLEXPORT void fw_saver_main(Datum arg);
PG_FUNCTION_INFO_V1(sql_firewall_rules_changed);

static bool reload_rules = true;
static bool reload_objects = true;
static Oid	rules_oid = InvalidOid;
static Oid	objects_oid = InvalidOid;
static Oid	parents_oid = InvalidOid;

/* Trigger on the rule table: tell the loader, here and on standbys. */
Datum
sql_firewall_rules_changed(PG_FUNCTION_ARGS)
{
	TriggerData *trigdata = (TriggerData *) fcinfo->context;

	if (!CALLED_AS_TRIGGER(fcinfo))
		elog(ERROR, "sql_firewall_rules_changed is a trigger function");

	/* sent at commit, and part of the commit record */
	CacheInvalidateRelcacheByRelid(RelationGetRelid(trigdata->tg_relation));
	return PointerGetDatum(NULL);
}

static void
invalidated(Datum arg, Oid relid)
{
	if (relid == InvalidOid || relid == rules_oid || relid == parents_oid)
		reload_rules = true;
	if (relid == InvalidOid || relid == objects_oid)
		reload_objects = true;
}

static void
begin(void)
{
	SetCurrentStatementStartTimestamp();
	StartTransactionCommand();	/* also reads pending invalidations */
	SPI_connect();
	PushActiveSnapshot(GetTransactionSnapshot());
}

static void
end(void)
{
	PopActiveSnapshot();
	SPI_finish();
	CommitTransactionCommand();
	pgstat_report_stat(true);
}

static void
start_worker(void)
{
	pqsignal(SIGHUP, SignalHandlerForConfigReload);
	pqsignal(SIGTERM, die);
	BackgroundWorkerUnblockSignals();

	/* the workers' own statements are not checked */
	fw_internal = true;
	BackgroundWorkerInitializeConnection(fw_database, NULL, 0);

	SetConfigOption("search_path", "pg_catalog", PGC_SUSET, PGC_S_OVERRIDE);
	SetConfigOption("lock_timeout", "1s", PGC_SUSET, PGC_S_OVERRIDE);
	SetConfigOption("statement_timeout", "0", PGC_SUSET, PGC_S_OVERRIDE);
	/* for new snapshots within a transaction; serializable fails on standbys */
	SetConfigOption("default_transaction_isolation", "read committed",
					PGC_SUSET, PGC_S_OVERRIDE);
}

/*
 * Is the extension created here?  Only then is a table of this name ours.
 * Caller has a transaction.
 */
static bool
table_exists(void)
{
	Oid			schema;

	if (!OidIsValid(get_extension_oid("sql_firewall", true)))
		return false;
	schema = get_namespace_oid("sql_firewall", true);
	if (!OidIsValid(schema))
		return false;
	rules_oid = get_relname_relid("statements", schema);
	objects_oid = get_relname_relid("objects", schema);
	parents_oid = get_relname_relid("parents", schema);
	return OidIsValid(rules_oid) && OidIsValid(objects_oid) &&
		OidIsValid(parents_oid);
}

static void
nap(void)
{
	(void) WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH,
					 1000, PG_WAIT_EXTENSION);
	ResetLatch(MyLatch);
	CHECK_FOR_INTERRUPTS();
	if (ConfigReloadPending)
	{
		ConfigReloadPending = false;
		ProcessConfigFile(PGC_SIGHUP);
		reload_objects = true;	/* sql_firewall.seal_after_days */
	}
}

/* A name kept in UTF-8, for the rules database. */
static char *
from_utf8(const char *name)
{
	return fw_convert(name, strlen(name), PG_UTF8, GetDatabaseEncoding());
}

/* Column of the current row as an int, name or byte string. */
static Datum
column(uint64 row, int number)
{
	bool		isnull;

	return SPI_getbinval(SPI_tuptable->vals[row], SPI_tuptable->tupdesc,
						 number, &isnull);
}

static bool
is_null(uint64 row, int number)
{
	bool		isnull;

	(void) SPI_getbinval(SPI_tuptable->vals[row], SPI_tuptable->tupdesc,
						 number, &isnull);
	return isnull;
}

/* The filters in an array, at most FW_MAX_FILTERS; returns how many, or -1. */
static int
read_filters(uint64 row, int number, uint8 filters[][FW_DIGEST_LEN])
{
	Datum	   *elements;
	bool	   *nulls;
	int			count;

	deconstruct_array(DatumGetArrayTypeP(column(row, number)), BYTEAOID, -1,
					  false, TYPALIGN_INT, &elements, &nulls, &count);
	if (count > FW_MAX_FILTERS)
		return -1;
	for (int i = 0; i < count; i++)
	{
		bytea	   *filter = nulls[i] ? NULL : DatumGetByteaPP(elements[i]);

		if (!filter || VARSIZE_ANY_EXHDR(filter) != FW_DIGEST_LEN)
			return -1;
		memcpy(filters[i], VARDATA_ANY(filter), FW_DIGEST_LEN);
	}
	return count;
}

/* The parts of a split statement, from its base and filters columns. */
static void
read_split(uint64 row, int base_column, int filters_column, FwSplit *split)
{
	bytea	   *base;
	int			count;

	memset(split, 0, sizeof(*split));
	if (is_null(row, base_column))
		return;
	base = DatumGetByteaPP(column(row, base_column));
	count = read_filters(row, filters_column, split->filters);
	if (count < 0 || VARSIZE_ANY_EXHDR(base) != FW_DIGEST_LEN)
		return;
	memcpy(split->base, VARDATA_ANY(base), FW_DIGEST_LEN);
	split->nfilters = count;
	split->split = true;
}

/* Append the approved parents to the rules, each under a digest of its parts. */
static uint64
add_parents(FwRule **rules, uint64 count, Oid *types, Datum *values)
{
	uint64		parents;

	if (SPI_execute_with_args("SELECT dbname, rolename, base, filters "
							  "FROM sql_firewall.parents "
							  "WHERE fingerprint_version = $1",
							  1, types, values, NULL, false, 0) != SPI_OK_SELECT)
		elog(ERROR, "sql_firewall could not read the parents");
	parents = SPI_processed;
	if (parents == 0)
		return count;
	*rules = repalloc_huge(*rules, (count + parents) * sizeof(FwRule));
	for (uint64 i = 0; i < parents; i++)
	{
		FwRule	   *rule = &(*rules)[count];
		FwSplit		split;

		read_split(i, 3, 4, &split);
		if (!split.split)
			continue;
		memset(rule, 0, sizeof(*rule));
		namestrcpy(&rule->key.dbname, NameStr(*DatumGetName(column(i, 1))));
		namestrcpy(&rule->key.rolename, NameStr(*DatumGetName(column(i, 2))));
		rule->key.kind = FW_KIND_PARENT;
		fw_parent_digest(split.base, (const uint8 *) split.filters,
						 split.nfilters, rule->key.digest);
		rule->encoding = GetDatabaseEncoding();
		rule->query = "";
		count++;
	}
	return count;
}

/*
 * Read the table into shared memory.  Caller has a transaction.
 *
 * The queries are not marked read-only, so that each takes a new snapshot.  The
 * transaction's own may be older than the invalidation that asked for this
 * load, and the change would then be missed until the next one.
 */
static void
load(void)
{
	static int64 reported_skipped = 0;
	static uint32 reported_dropped = 0;
	/* rules made by any major version count: the digests are alike */
	Oid			types[1] = {INT4OID};
	Datum		values[1] = {Int32GetDatum(FW_ENCODING_VERSION)};
	FwRule	   *rules;
	uint64		count;
	uint64		usable = 0;
	int64		skipped;
	bool		trees;
	StringInfoData sql;
	uint32		dropped;

	if (SPI_execute_with_args("SELECT count(*) FROM sql_firewall.statements "
							  "WHERE status IN ('approved', 'refused') AND "
							  "fingerprint_version <> $1",
							  1, types, values, NULL, false, 0) != SPI_OK_SELECT)
		elog(ERROR, "sql_firewall could not read the rules");
	skipped = DatumGetInt64(column(0, 1));

	/* the column comes with version 1.1 of the extension */
	trees = get_attnum(rules_oid, "tree") != InvalidAttrNumber;
	fw_store_trees_ready(trees);

	/* refused rows first, so that sql_firewall.max never leaves one out */
	initStringInfo(&sql);
	appendStringInfo(&sql, "SELECT dbname, rolename, kind, digest, encoding, query, "
							  "status = 'refused', base, filters, "
							  "checks <> '{}' OR 'unassessed' = ANY (traits), "
							  "coalesce(decided_at::date - date '2000-01-01', 0), "
							  "%s FROM sql_firewall.statements "
							  "WHERE status IN ('approved', 'refused') AND "
							  "fingerprint_version = $1 "
							  "ORDER BY 7 DESC",
					 trees ? "tree IS NOT NULL" : "false");
	if (SPI_execute_with_args(sql.data,
							  1, types, values, NULL, false, 0) != SPI_OK_SELECT)
		elog(ERROR, "sql_firewall could not read the rules");

	/* read every row before changing anything, so an error changes nothing */
	count = SPI_processed;
	rules = MemoryContextAllocHuge(CurrentMemoryContext,
								   Max(count, 1) * sizeof(FwRule));
	for (uint64 i = 0; i < count; i++)
	{
		FwRule	   *rule = &rules[usable];
		bytea	   *digest = DatumGetByteaPP(column(i, 4));
		bytea	   *query = DatumGetByteaPP(column(i, 6));

		memset(&rule->key, 0, sizeof(rule->key));
		namestrcpy(&rule->key.dbname, NameStr(*DatumGetName(column(i, 1))));
		namestrcpy(&rule->key.rolename, NameStr(*DatumGetName(column(i, 2))));
		rule->key.kind = DatumGetInt32(column(i, 3));
		rule->encoding = DatumGetInt32(column(i, 5));
		rule->refused = DatumGetBool(column(i, 7));
		rule->has_tree = DatumGetBool(column(i, 12));
		/* any flag will do: a flagged rule takes no part in templates */
		rule->checks = DatumGetBool(column(i, 10)) ? FW_TRAIT_UNASSESSED : 0;
		read_split(i, 8, 9, &rule->split);
		rule->day = DatumGetInt32(column(i, 11));
		if (VARSIZE_ANY_EXHDR(digest) != FW_DIGEST_LEN ||
			!PG_VALID_BE_ENCODING(rule->encoding))
			continue;
		memcpy(rule->key.digest, VARDATA_ANY(digest), FW_DIGEST_LEN);
		rule->query = VARDATA_ANY(query);
		rule->query_len = VARSIZE_ANY_EXHDR(query);
		usable++;
	}
	usable = add_parents(&rules, usable, types, values);
	dropped = fw_store_load(rules, usable);

	if (skipped != reported_skipped && skipped > 0)
		ereport(LOG,
				(errmsg("sql_firewall ignores %lld rules made for another version",
						(long long) skipped),
				 errhint("Learn or approve those statements again.")));
	if (dropped != reported_dropped && dropped > 0)
		ereport(LOG,
				(errmsg("sql_firewall could not load %u rules", dropped),
				 errdetail("sql_firewall.max is %d.", fw_max_rules),
				 errhint("Raise sql_firewall.max and restart; until then the statements are not allowed.")));
	reported_skipped = skipped;
	reported_dropped = dropped;
}

/* The known objects, read like the rules. */
static void
load_objects(void)
{
	static uint32 reported_dropped = 0;
	uint32		dropped;
	FwObject   *objects;
	uint64		count;
	uint64		usable = 0;
	Oid			types[1] = {INT4OID};
	Datum		values[1] = {Int32GetDatum(fw_seal_after_days)};

	/* sealed: no new column for that many days */
	if (SPI_execute_with_args("SELECT dbname, rolename, action, name, "
							  "columns <> '{}' AND columns_changed <= "
							  "(now() AT TIME ZONE 'UTC')::date - $1, templates "
							  "FROM sql_firewall.objects",
							  1, types, values, NULL, false, 0) != SPI_OK_SELECT)
		elog(ERROR, "sql_firewall could not read the known objects");
	count = SPI_processed;
	objects = MemoryContextAllocHuge(CurrentMemoryContext,
									 Max(count, 1) * sizeof(FwObject));
	for (uint64 i = 0; i < count; i++)
	{
		FwKey		owner;
		char	   *action = TextDatumGetCString(column(i, 3));
		char	   *name = TextDatumGetCString(column(i, 4));
		char	   *utf8 = fw_convert(name, strlen(name), GetDatabaseEncoding(), PG_UTF8);

		memset(&owner, 0, sizeof(owner));
		namestrcpy(&owner.dbname, NameStr(*DatumGetName(column(i, 1))));
		namestrcpy(&owner.rolename, NameStr(*DatumGetName(column(i, 2))));
		if (strlen(utf8) >= FW_OBJECT_NAME_LEN)
			continue;
		for (FwAction a = FW_USE_SELECT; a <= FW_USE_FUNCTION; a++)
			if (strcmp(action, fw_action_name(a)) == 0)
			{
				fw_object_key(&objects[usable].key, &owner, a, utf8);
				objects[usable].sealed = DatumGetBool(column(i, 5));
				objects[usable].templated = DatumGetBool(column(i, 6));
				usable++;
			}
	}
	dropped = fw_store_load_objects(objects, usable) + (count - usable);
	if (dropped != reported_dropped && dropped > 0)
		ereport(LOG,
				(errmsg("sql_firewall could not load %u known objects", dropped),
				 errdetail("It knows at most %d, with names shorter than %d bytes.",
						   FW_MAX_OBJECTS, FW_OBJECT_NAME_LEN),
				 errhint("Delete unused rows of sql_firewall.objects; until then they count as unknown.")));
	reported_dropped = dropped;
}

/* The known columns of those objects. */
static void
load_columns(void)
{
	static uint32 reported_dropped = 0;
	uint32		dropped;
	FwColumnKey *columns;
	uint64		count;
	uint64		usable = 0;

	if (SPI_execute("SELECT dbname, rolename, action, name, unnest(columns) "
					"FROM sql_firewall.objects", false, 0) != SPI_OK_SELECT)
		elog(ERROR, "sql_firewall could not read the known columns");
	count = SPI_processed;
	columns = MemoryContextAllocHuge(CurrentMemoryContext,
									 Max(count, 1) * sizeof(FwColumnKey));
	for (uint64 i = 0; i < count; i++)
	{
		FwKey		owner;
		char	   *action = TextDatumGetCString(column(i, 3));
		char	   *name = TextDatumGetCString(column(i, 4));
		char	   *col = TextDatumGetCString(column(i, 5));
		char	   *utf8 = fw_convert(name, strlen(name), GetDatabaseEncoding(), PG_UTF8);
		char	   *column_utf8 = fw_convert(col, strlen(col), GetDatabaseEncoding(), PG_UTF8);

		memset(&owner, 0, sizeof(owner));
		namestrcpy(&owner.dbname, NameStr(*DatumGetName(column(i, 1))));
		namestrcpy(&owner.rolename, NameStr(*DatumGetName(column(i, 2))));
		if (strlen(utf8) >= FW_OBJECT_NAME_LEN ||
			strlen(column_utf8) >= NAMEDATALEN)
			continue;
		for (FwAction a = FW_USE_SELECT; a <= FW_USE_FUNCTION; a++)
			if (strcmp(action, fw_action_name(a)) == 0)
			{
				memset(&columns[usable], 0, sizeof(FwColumnKey));
				fw_object_key(&columns[usable].object, &owner, a, utf8);
				strlcpy(NameStr(columns[usable].column), column_utf8,
						NAMEDATALEN);
				usable++;
			}
	}
	dropped = fw_store_load_columns(columns, usable);
	if (dropped != reported_dropped && dropped > 0)
		ereport(LOG,
				(errmsg("sql_firewall could not load %u known columns", dropped),
				 errdetail("It knows at most %d.", FW_MAX_COLUMNS)));
	reported_dropped = dropped;
}

void
fw_loader_main(Datum arg)
{
	bool		complained = false;
	TimestampTz sealed_at = 0;

	start_worker();
	CacheRegisterRelcacheCallback(invalidated, (Datum) 0);

	for (;;)
	{
		MemoryContext old = CurrentMemoryContext;
		bool		there;

		/* a table action seals with time, not only with a change */
		if (TimestampDifferenceExceeds(sealed_at, GetCurrentTimestamp(),
									   10 * 60 * 1000))
		{
			sealed_at = GetCurrentTimestamp();
			reload_objects = true;
		}

		begin();
		there = table_exists();
		if (there && reload_rules)
		{
			reload_rules = false;
			load();
		}
		if (there && reload_objects)
		{
			reload_objects = false;
			load_objects();
			load_columns();
		}
		end();
		MemoryContextSwitchTo(old);

		if (there)
			fw_store_synced();
		else
		{
			reload_rules = reload_objects = true;
			if (!complained)
				ereport(LOG,
						(errmsg("sql_firewall has no rule table in database \"%s\"",
								fw_database),
						 errhint("Run CREATE EXTENSION sql_firewall there, or set sql_firewall.database.")));
		}
		complained = !there;
		nap();
	}
}

/* Insert one batch of learned rules.  Returns false when there is none. */
static bool
save_batch(void)
{
	Oid			types[12] = {NAMEOID, NAMEOID, INT4OID, BYTEAOID, INT4OID,
	INT4OID, INT4OID, BYTEAOID, TEXTOID, TEXTOID, BYTEAOID, BYTEAARRAYOID};
	FwRule	   *rules;
	MemoryContext old = CurrentMemoryContext;
	int			count = 0;

	begin();
	if (table_exists())
	{
		/* delete and reset exclude this, so nothing they forget comes back */
		if (SPI_execute("LOCK TABLE sql_firewall.statements IN ROW EXCLUSIVE MODE",
						false, 0) != SPI_OK_UTILITY)
			elog(ERROR, "sql_firewall could not lock the rules");
		rules = palloc(SAVE_BATCH * sizeof(FwRule));
		count = fw_store_unsaved(rules, SAVE_BATCH);
	}
	for (int i = 0; i < count; i++)
	{
		FwRule	   *rule = &rules[i];
		bytea	   *digest = palloc(VARHDRSZ + FW_DIGEST_LEN);
		bytea	   *query = palloc(VARHDRSZ + rule->query_len);
		char	   *checks = fw_risk_list(rule->checks);
		char	   *traits = fw_trait_list(rule->checks);
		Datum		values[12];
		char		nulls[13] = "            ";

		SET_VARSIZE(digest, VARHDRSZ + FW_DIGEST_LEN);
		memcpy(VARDATA(digest), rule->key.digest, FW_DIGEST_LEN);
		SET_VARSIZE(query, VARHDRSZ + rule->query_len);
		memcpy(VARDATA(query), rule->query, rule->query_len);
		values[0] = NameGetDatum(&rule->key.dbname);
		values[1] = NameGetDatum(&rule->key.rolename);
		values[2] = Int32GetDatum(rule->key.kind);
		values[3] = PointerGetDatum(digest);
		values[4] = Int32GetDatum(FW_ENCODING_VERSION);
		values[5] = Int32GetDatum(PG_VERSION_NUM / 10000);
		values[6] = Int32GetDatum(rule->encoding);
		values[7] = PointerGetDatum(query);
		if (checks)
			values[8] = CStringGetTextDatum(checks);
		else
			nulls[8] = 'n';
		if (traits)
			values[9] = CStringGetTextDatum(traits);
		else
			nulls[9] = 'n';
		if (rule->split.split)
			values[10] = fw_split_base(&rule->split);
		else
			nulls[10] = 'n';
		values[11] = fw_split_filters(&rule->split);
		/* what was only observed or rejected is learned; refused stays */
		if (SPI_execute_with_args("INSERT INTO sql_firewall.statements AS s "
								  "(dbname, rolename, kind, digest, "
								  "fingerprint_version, pg_version, encoding, "
								  "query, status, decided_at, checks, traits, "
								  "base, filters, uses_complete) "
								  "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, "
								  "'approved', now(), "
								  "coalesce(string_to_array($9, ', '), '{}'), "
								  "coalesce(string_to_array($10, ', '), '{}'), "
								  /* what a learned rule uses is not kept */
								  "$11, $12, false) "
								  "ON CONFLICT (dbname, rolename, kind, digest, "
								  "fingerprint_version) DO UPDATE "
								  "SET status = 'approved', decided_at = now(), "
								  "traits = excluded.traits, "
								  "base = excluded.base, filters = excluded.filters, "
								  "checks = ARRAY(SELECT DISTINCT c FROM "
								  "unnest(s.checks || excluded.checks) c ORDER BY c) "
								  "WHERE s.status IN ('observed', 'pending')",
								  12, types, values, nulls, false, 0) != SPI_OK_INSERT)
			elog(ERROR, "sql_firewall could not save a learned rule");
	}
	/* the copies live in the transaction's memory: note them before it ends */
	if (count > 0)
	{
		FwRule	   *done = MemoryContextAlloc(old, count * sizeof(FwRule));

		memcpy(done, rules, count * sizeof(FwRule));
		end();
		fw_store_saved(done, count);
		pfree(done);
	}
	else
		end();
	MemoryContextSwitchTo(old);

	return count == SAVE_BATCH;
}

/* Insert one batch of learned objects.  Returns false when there is none. */
static bool
save_objects(void)
{
	Oid			types[4] = {NAMEOID, NAMEOID, TEXTOID, TEXTOID};
	FwObject   *objects = palloc(SAVE_BATCH * sizeof(FwObject));
	MemoryContext old = CurrentMemoryContext;
	int			count = 0;

	begin();
	if (table_exists())
	{
		if (SPI_execute("LOCK TABLE sql_firewall.objects IN ROW EXCLUSIVE MODE",
						false, 0) != SPI_OK_UTILITY)
			elog(ERROR, "sql_firewall could not lock the known objects");
		count = fw_store_unsaved_objects(objects, SAVE_BATCH);
	}
	for (int i = 0; i < count; i++)
	{
		FwObject   *object = &objects[i];
		Datum		values[4];

		values[0] = NameGetDatum(&object->key.dbname);
		values[1] = NameGetDatum(&object->key.rolename);
		values[2] = CStringGetTextDatum(fw_action_name(object->key.action));
		values[3] = CStringGetTextDatum(from_utf8(object->key.name));
		if (SPI_execute_with_args("INSERT INTO sql_firewall.objects "
								  "(dbname, rolename, action, name) "
								  "VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
								  4, types, values, NULL, false, 0) != SPI_OK_INSERT)
			elog(ERROR, "sql_firewall could not save a known object");
	}
	end();
	MemoryContextSwitchTo(old);
	fw_store_saved_objects(objects, count);
	pfree(objects);

	return count == SAVE_BATCH;
}

/* Fill in one batch of trees.  Returns false when there is none left. */
static bool
save_trees(void)
{
	Oid			types[6] = {NAMEOID, NAMEOID, INT4OID, BYTEAOID, INT4OID,
	BYTEAOID};
	FwTree	   *trees = NULL;
	MemoryContext old = CurrentMemoryContext;
	int			count = 0;

	begin();
	if (table_exists() && get_attnum(rules_oid, "tree") != InvalidAttrNumber)
	{
		/* delete and reset exclude this, as they do the other saves */
		if (SPI_execute("LOCK TABLE sql_firewall.statements IN ROW EXCLUSIVE MODE",
						false, 0) != SPI_OK_UTILITY)
			elog(ERROR, "sql_firewall could not lock the statements");
		trees = palloc(SAVE_BATCH * sizeof(FwTree));
		count = fw_store_unsaved_trees(trees, SAVE_BATCH);
	}
	for (int i = 0; i < count; i++)
	{
		FwTree	   *tree = &trees[i];
		bytea	   *digest = palloc(VARHDRSZ + FW_DIGEST_LEN);
		bytea	   *value = palloc(VARHDRSZ + tree->len);
		Datum		values[6];

		SET_VARSIZE(digest, VARHDRSZ + FW_DIGEST_LEN);
		memcpy(VARDATA(digest), tree->key.digest, FW_DIGEST_LEN);
		SET_VARSIZE(value, VARHDRSZ + tree->len);
		memcpy(VARDATA(value), tree->data, tree->len);
		values[0] = NameGetDatum(&tree->key.dbname);
		values[1] = NameGetDatum(&tree->key.rolename);
		values[2] = Int32GetDatum(tree->key.kind);
		values[3] = PointerGetDatum(digest);
		values[4] = Int32GetDatum(FW_ENCODING_VERSION);
		values[5] = PointerGetDatum(value);
		if (SPI_execute_with_args("UPDATE sql_firewall.statements SET tree = $6 "
								  "WHERE dbname = $1 AND rolename = $2 AND "
								  "kind = $3 AND digest = $4 AND "
								  "fingerprint_version = $5 AND tree IS NULL",
								  6, types, values, NULL, false, 0) != SPI_OK_UPDATE)
			elog(ERROR, "sql_firewall could not save a tree");
	}
	/* the copies live in the transaction's memory: note them before it ends */
	if (count > 0)
	{
		FwTree	   *done = MemoryContextAlloc(old, count * sizeof(FwTree));

		memcpy(done, trees, count * sizeof(FwTree));
		end();
		fw_store_saved_trees(done, count);
		pfree(done);
	}
	else
		end();
	MemoryContextSwitchTo(old);

	return count == SAVE_BATCH;
}

static Datum
names(const NameData *values, int count)
{
	Datum		datums[FW_MAX_ROLES];

	for (int i = 0; i < count; i++)
		datums[i] = NameGetDatum(&values[i]);
	return PointerGetDatum(construct_array(datums, count, NAMEOID, NAMEDATALEN,
										   false, TYPALIGN_CHAR));
}

static Datum
digest_bytea(const uint8 *digest)
{
	bytea	   *result = palloc(VARHDRSZ + FW_DIGEST_LEN);

	SET_VARSIZE(result, VARHDRSZ + FW_DIGEST_LEN);
	memcpy(VARDATA(result), digest, FW_DIGEST_LEN);
	return PointerGetDatum(result);
}

/* The base of a split statement; the caller checks split->split. */
Datum
fw_split_base(const FwSplit *split)
{
	return digest_bytea(split->base);
}

Datum
fw_split_filters(const FwSplit *split)
{
	Datum		datums[FW_MAX_FILTERS];

	for (int i = 0; i < split->nfilters; i++)
		datums[i] = digest_bytea(split->filters[i]);
	return PointerGetDatum(construct_array(datums, split->nfilters, BYTEAOID,
										   -1, false, TYPALIGN_INT));
}

/*
 * "action name" strings ended by an empty one, as a text array.  A last string
 * of "..." says that more did not fit.
 */
Datum
fw_uses_array(const char *uses, bool *complete)
{
	Datum		datums[FW_USES_LEN / 2];
	int			count = 0;

	*complete = true;
	for (const char *use = uses; *use; use += strlen(use) + 1)
	{
		if (strcmp(use, "...") == 0)
			*complete = false;
		else
			datums[count++] =
				CStringGetTextDatum(from_utf8(use));
	}
	return PointerGetDatum(construct_array(datums, count, TEXTOID, -1, false,
										   TYPALIGN_INT));
}

/*
 * Save one batch of observed and pending statements.  They add evidence to
 * such rows only, and never change an approved or refused one.
 */
static int
save_seen(void)
{
	Oid			types[16] = {NAMEOID, NAMEOID, INT4OID, BYTEAOID, INT4OID,
		INT4OID, INT4OID, BYTEAOID, TEXTOID, TEXTOID, TEXTARRAYOID, NAMEARRAYOID,
	BOOLOID, TEXTOID, BYTEAOID, BYTEAARRAYOID};
	FwSeen	  **copies = NULL;
	MemoryContext old = CurrentMemoryContext;
	int			count = 0;

	begin();
	if (table_exists())
	{
		/* delete and reset exclude this, so nothing they forget comes back */
		if (SPI_execute("LOCK TABLE sql_firewall.statements IN ROW EXCLUSIVE MODE",
						false, 0) != SPI_OK_UTILITY)
			elog(ERROR, "sql_firewall could not lock the statements");
		copies = palloc(SAVE_BATCH * sizeof(FwSeen *));
		count = fw_store_unsaved_seen(copies, SAVE_BATCH);
	}
	for (int i = 0; i < count; i++)
	{
		FwSeen	   *seen = copies[i];
		int			len = strlen(seen->data);
		bytea	   *digest = palloc(VARHDRSZ + FW_DIGEST_LEN);
		bytea	   *query = palloc(VARHDRSZ + len);
		char	   *checks = fw_risk_list(seen->checks);
		char	   *traits = fw_trait_list(seen->checks);
		Datum		values[16];
		char		nulls[17] = "                ";
		bool		complete;

		SET_VARSIZE(digest, VARHDRSZ + FW_DIGEST_LEN);
		memcpy(VARDATA(digest), seen->key.digest, FW_DIGEST_LEN);
		SET_VARSIZE(query, VARHDRSZ + len);
		memcpy(VARDATA(query), seen->data, len);
		values[0] = NameGetDatum(&seen->key.dbname);
		values[1] = NameGetDatum(&seen->key.rolename);
		values[2] = Int32GetDatum(seen->key.kind);
		values[3] = PointerGetDatum(digest);
		values[4] = Int32GetDatum(FW_ENCODING_VERSION);
		values[5] = Int32GetDatum(PG_VERSION_NUM / 10000);
		values[6] = Int32GetDatum(seen->encoding);
		values[7] = PointerGetDatum(query);
		values[8] = CStringGetTextDatum(seen->status == FW_PENDING ?
										"pending" : "observed");
		if (checks)
			values[9] = CStringGetTextDatum(checks);
		else
			nulls[9] = 'n';
		values[10] = fw_uses_array(FW_SEEN_USES(seen), &complete);
		values[11] = names(seen->roles, seen->nroles);
		values[12] = BoolGetDatum(complete);
		if (traits)
			values[13] = CStringGetTextDatum(traits);
		else
			nulls[13] = 'n';
		if (seen->split.split)
			values[14] = fw_split_base(&seen->split);
		else
			nulls[14] = 'n';
		values[15] = fw_split_filters(&seen->split);
		if (SPI_execute_with_args("INSERT INTO sql_firewall.statements AS s "
								  "(dbname, rolename, kind, digest, "
								  "fingerprint_version, pg_version, encoding, "
								  "query, status, checks, uses, roles, uses_complete, traits, "
								  "base, filters) "
								  "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, "
								  "coalesce(string_to_array($10, ', '), '{}'), "
								  "$11, $12, $13, "
								  "coalesce(string_to_array($14, ', '), '{}'), $15, $16) "
								  "ON CONFLICT (dbname, rolename, kind, digest, "
								  "fingerprint_version) DO UPDATE SET "
								  "status = CASE WHEN excluded.status = 'pending' "
								  "THEN 'pending' ELSE s.status END, "
								  "checks = ARRAY(SELECT DISTINCT c FROM "
								  "unnest(s.checks || excluded.checks) c ORDER BY c), "
								  /* assessed now, though it was not then */
								  "traits = CASE WHEN 'unassessed' = ANY (s.traits) "
								  "THEN excluded.traits ELSE s.traits END, "
								  "uses = excluded.uses, "
								  "uses_complete = excluded.uses_complete, "
								  "roles = (ARRAY(SELECT DISTINCT r FROM "
								  "unnest(s.roles || excluded.roles) r))[1:3], "
								  "days = s.days + (s.last_seen < excluded.last_seen)::int, "
								  "last_seen = greatest(s.last_seen, excluded.last_seen) "
								  /* don't rewrite a row for nothing */
								  "WHERE s.status IN ('observed', 'pending') AND ("
								  "(excluded.status = 'pending' AND s.status <> 'pending') "
								  "OR s.last_seen < excluded.last_seen "
								  "OR NOT excluded.checks <@ s.checks "
								  "OR (cardinality(s.roles) < 3 AND NOT excluded.roles <@ s.roles) "
								  "OR s.uses <> excluded.uses "
								  "OR ('unassessed' = ANY (s.traits) AND "
								  "'unassessed' <> ALL (excluded.traits)))",
								  16, types, values, nulls, false, 0) != SPI_OK_INSERT)
			elog(ERROR, "sql_firewall could not save a statement");
	}
	/* the copies live in the transaction's memory: note them before it ends */
	if (count > 0)
	{
		FwSeen	  **done = MemoryContextAlloc(old, count * sizeof(FwSeen *));
		Size		size = offsetof(FwSeen, data);

		for (int i = 0; i < count; i++)
		{
			done[i] = MemoryContextAlloc(old, size);
			memcpy(done[i], copies[i], size);
		}
		end();
		fw_store_saved_seen(done, count);
		for (int i = 0; i < count; i++)
			pfree(done[i]);
		pfree(done);
	}
	else
		end();
	MemoryContextSwitchTo(old);

	return count;
}

/*
 * Keep the observed and pending rows within their limit, dropping first those
 * seen on one day only, the longest ago.
 */
static void
prune_seen(void)
{
	MemoryContext old = CurrentMemoryContext;
	Oid			types[1] = {INT4OID};
	Datum		values[1] = {Int32GetDatum(FW_MAX_SEEN_ROWS)};
	uint64		dropped = 0;

	begin();
	if (table_exists())
	{
		/* the status is tested again, for a row approved meanwhile */
		if (SPI_execute_with_args("DELETE FROM sql_firewall.statements "
								  "WHERE status IN ('observed', 'pending') AND ctid IN "
								  "(SELECT ctid FROM sql_firewall.statements "
								  "WHERE status IN ('observed', 'pending') "
								  "ORDER BY days > 1 DESC, last_seen DESC "
								  "OFFSET $1)",
								  1, types, values, NULL, false, 0) != SPI_OK_DELETE)
			elog(ERROR, "sql_firewall could not limit the statements");
		dropped = SPI_processed;
	}
	end();
	MemoryContextSwitchTo(old);

	if (dropped > 0)
		ereport(LOG,
				(errmsg("sql_firewall dropped %llu observed or pending statements",
						(unsigned long long) dropped),
				 errdetail("It keeps at most %d.", FW_MAX_SEEN_ROWS)));
}

/* Add one batch of new columns to their objects.  Returns false when none. */
static bool
save_columns(void)
{
	Oid			types[5] = {NAMEOID, NAMEOID, TEXTOID, TEXTOID, TEXTOID};
	FwColumn   *columns = palloc(SAVE_BATCH * sizeof(FwColumn));
	MemoryContext old = CurrentMemoryContext;
	int			count = 0;

	begin();
	if (table_exists())
	{
		if (SPI_execute("LOCK TABLE sql_firewall.objects IN ROW EXCLUSIVE MODE",
						false, 0) != SPI_OK_UTILITY)
			elog(ERROR, "sql_firewall could not lock the known objects");
		count = fw_store_unsaved_columns(columns, SAVE_BATCH);
	}
	for (int i = 0; i < count; i++)
	{
		FwColumn   *col = &columns[i];
		const char *name = NameStr(col->key.column);
		Datum		values[5];

		values[0] = NameGetDatum(&col->key.object.dbname);
		values[1] = NameGetDatum(&col->key.object.rolename);
		values[2] = CStringGetTextDatum(fw_action_name(col->key.object.action));
		values[3] = CStringGetTextDatum(from_utf8(col->key.object.name));
		values[4] = CStringGetTextDatum(from_utf8(name));
		if (SPI_execute_with_args("UPDATE sql_firewall.objects "
								  "SET columns = array_append(columns, $5), "
								  "columns_changed = (now() AT TIME ZONE 'UTC')::date "
								  "WHERE dbname = $1 AND rolename = $2 "
								  "AND action = $3 AND name = $4 "
								  "AND NOT $5 = ANY (columns)",
								  5, types, values, NULL, false, 0) != SPI_OK_UPDATE)
			elog(ERROR, "sql_firewall could not save a known column");
	}
	end();
	MemoryContextSwitchTo(old);
	fw_store_saved_columns(columns, count);
	pfree(columns);

	return count == SAVE_BATCH;
}

/* Runs on a primary only.  If it fails, only learning is delayed. */
void
fw_saver_main(Datum arg)
{
	bool		prune_due = false;
	TimestampTz last_prune = 0;

	start_worker();
	/* never wait for a standby */
	SetConfigOption("synchronous_commit", "local", PGC_SUSET, PGC_S_OVERRIDE);
	SetConfigOption("default_transaction_read_only", "off", PGC_SUSET,
					PGC_S_OVERRIDE);

	for (;;)
	{
		if (fw_store_has_unsaved())
		{
			while (save_batch())
				CHECK_FOR_INTERRUPTS();
			while (save_objects())
				CHECK_FOR_INTERRUPTS();
			while (save_columns())
				CHECK_FOR_INTERRUPTS();
			/* last, and not for long, so that a flood delays no learning */
			{
				int			batches = 0;
				int			count;
				bool		saved = false;

				while (batches++ < 10 && (count = save_seen()) > 0)
				{
					saved = true;
					CHECK_FOR_INTERRUPTS();
					if (count < SAVE_BATCH)
						break;
				}
				prune_due |= saved;
			}
		}
		/* after the rows they belong to */
		if (fw_store_has_unsaved_trees())
			while (save_trees())
				CHECK_FOR_INTERRUPTS();
		/* it reads the table, so not more than once a minute */
		if (prune_due &&
			(last_prune == 0 ||
			 TimestampDifferenceExceeds(last_prune, GetCurrentTimestamp(),
										60 * 1000)))
		{
			prune_seen();
			last_prune = GetCurrentTimestamp();
			prune_due = false;
		}
		nap();
	}
}

void
fw_workers_init(void)
{
	BackgroundWorker worker = {0};

	worker.bgw_flags = BGWORKER_SHMEM_ACCESS | BGWORKER_BACKEND_DATABASE_CONNECTION;
	worker.bgw_restart_time = 5;
	strcpy(worker.bgw_library_name, "sql_firewall");

	worker.bgw_start_time = BgWorkerStart_ConsistentState;
	strcpy(worker.bgw_function_name, "fw_loader_main");
	strcpy(worker.bgw_name, "sql_firewall loader");
	strcpy(worker.bgw_type, "sql_firewall loader");
	RegisterBackgroundWorker(&worker);

	/* after promotion, on a standby */
	worker.bgw_start_time = BgWorkerStart_RecoveryFinished;
	strcpy(worker.bgw_function_name, "fw_saver_main");
	strcpy(worker.bgw_name, "sql_firewall saver");
	strcpy(worker.bgw_type, "sql_firewall saver");
	RegisterBackgroundWorker(&worker);
}
