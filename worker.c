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
#include "utils/builtins.h"
#include "utils/guc.h"
#include "utils/inval.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/rel.h"
#include "utils/snapmgr.h"
#if PG_VERSION_NUM >= 160000
#include "varatt.h"
#endif

#include "sql_firewall.h"

#define SAVE_BATCH	100

PGDLLEXPORT void fw_loader_main(Datum arg);
PGDLLEXPORT void fw_saver_main(Datum arg);
PG_FUNCTION_INFO_V1(sql_firewall_rules_changed);

static bool reload = true;
static Oid	rules_oid = InvalidOid;
static Oid	objects_oid = InvalidOid;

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
	if (relid == InvalidOid || relid == rules_oid || relid == objects_oid)
		reload = true;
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
	rules_oid = get_relname_relid("rules", schema);
	objects_oid = get_relname_relid("objects", schema);
	return OidIsValid(rules_oid) && OidIsValid(objects_oid);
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
	}
}

/* Column of the current row as an int, name or byte string. */
static Datum
column(uint64 row, int number)
{
	bool		isnull;

	return SPI_getbinval(SPI_tuptable->vals[row], SPI_tuptable->tupdesc,
						 number, &isnull);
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
	Oid			types[2] = {INT4OID, INT4OID};
	Datum		values[2] = {
		Int32GetDatum(FW_ENCODING_VERSION),
		Int32GetDatum(PG_VERSION_NUM / 10000)
	};
	FwRule	   *rules;
	uint64		count;
	uint64		usable = 0;
	int64		skipped;
	uint32		dropped;

	if (SPI_execute_with_args("SELECT count(*) FROM sql_firewall.rules "
							  "WHERE fingerprint_version <> $1 OR pg_version <> $2",
							  2, types, values, NULL, false, 0) != SPI_OK_SELECT)
		elog(ERROR, "sql_firewall could not read the rules");
	skipped = DatumGetInt64(column(0, 1));

	if (SPI_execute_with_args("SELECT dbname, rolename, kind, digest, encoding, query "
							  "FROM sql_firewall.rules "
							  "WHERE fingerprint_version = $1 AND pg_version = $2",
							  2, types, values, NULL, false, 0) != SPI_OK_SELECT)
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
		if (VARSIZE_ANY_EXHDR(digest) != FW_DIGEST_LEN ||
			!PG_VALID_BE_ENCODING(rule->encoding))
			continue;
		memcpy(rule->key.digest, VARDATA_ANY(digest), FW_DIGEST_LEN);
		rule->query = VARDATA_ANY(query);
		rule->query_len = VARSIZE_ANY_EXHDR(query);
		usable++;
	}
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
	FwObject   *objects;
	uint64		count;
	uint64		usable = 0;

	if (SPI_execute("SELECT dbname, rolename, action, name FROM sql_firewall.objects",
					false, 0) != SPI_OK_SELECT)
		elog(ERROR, "sql_firewall could not read the known objects");
	count = SPI_processed;
	objects = MemoryContextAllocHuge(CurrentMemoryContext,
									 Max(count, 1) * sizeof(FwObject));
	for (uint64 i = 0; i < count; i++)
	{
		FwKey		owner;
		char	   *action = TextDatumGetCString(column(i, 3));
		char	   *name = TextDatumGetCString(column(i, 4));
		char	   *utf8 = pg_server_to_any(name, strlen(name), PG_UTF8);

		memset(&owner, 0, sizeof(owner));
		namestrcpy(&owner.dbname, NameStr(*DatumGetName(column(i, 1))));
		namestrcpy(&owner.rolename, NameStr(*DatumGetName(column(i, 2))));
		if (strlen(utf8) >= FW_OBJECT_NAME_LEN)
			continue;
		for (FwAction a = FW_USE_SELECT; a <= FW_USE_FUNCTION; a++)
			if (strcmp(action, fw_action_name(a)) == 0)
			{
				fw_object_key(&objects[usable].key, &owner, a, utf8);
				strlcpy(objects[usable].name, utf8, FW_OBJECT_NAME_LEN);
				usable++;
			}
	}
	fw_store_load_objects(objects, usable);
}

void
fw_loader_main(Datum arg)
{
	bool		complained = false;

	start_worker();
	CacheRegisterRelcacheCallback(invalidated, (Datum) 0);

	for (;;)
	{
		MemoryContext old = CurrentMemoryContext;
		bool		there;

		begin();
		there = table_exists();
		if (there && reload)
		{
			reload = false;
			load();
			load_objects();
		}
		end();
		MemoryContextSwitchTo(old);

		if (there)
			fw_store_synced();
		else
		{
			reload = true;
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
	Oid			types[8] = {NAMEOID, NAMEOID, INT4OID, BYTEAOID, INT4OID,
	INT4OID, INT4OID, BYTEAOID};
	FwRule	   *rules;
	MemoryContext old = CurrentMemoryContext;
	int			count = 0;

	begin();
	if (table_exists())
	{
		/* delete and reset exclude this, so nothing they forget comes back */
		if (SPI_execute("LOCK TABLE sql_firewall.rules IN ROW EXCLUSIVE MODE",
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
		Datum		values[8];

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
		if (SPI_execute_with_args("INSERT INTO sql_firewall.rules "
								  "VALUES ($1, $2, $3, $4, $5, $6, $7, $8) "
								  "ON CONFLICT DO NOTHING",
								  8, types, values, NULL, false, 0) != SPI_OK_INSERT)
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
		values[3] = CStringGetTextDatum(pg_any_to_server(object->name,
														 strlen(object->name),
														 PG_UTF8));
		if (SPI_execute_with_args("INSERT INTO sql_firewall.objects "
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

/* Runs on a primary only.  If it fails, only learning is delayed. */
void
fw_saver_main(Datum arg)
{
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
