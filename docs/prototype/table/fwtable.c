/*
 * Prototype: rules in an ordinary table, no custom WAL.
 *
 * The loader copies the table into shared memory.  The saver writes learned
 * rules.  They are separate so that a save that fails or blocks can't stop the
 * loading.  Backends only ever read shared memory.
 */
#include "postgres.h"

#include "access/xact.h"
#include "access/xlog.h"
#include "catalog/namespace.h"
#include "commands/trigger.h"
#include "executor/spi.h"
#include "fmgr.h"
#include "miscadmin.h"
#include "pgstat.h"
#include "postmaster/bgworker.h"
#include "postmaster/interrupt.h"
#include "storage/ipc.h"
#include "storage/latch.h"
#include "storage/lwlock.h"
#include "storage/shmem.h"
#include "tcop/tcopprot.h"
#include "utils/builtins.h"
#include "utils/guc.h"
#include "utils/hsearch.h"
#include "utils/inval.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/rel.h"
#include "utils/snapmgr.h"
#include "utils/timestamp.h"

PG_MODULE_MAGIC;

#define KEYLEN	320
#define MAXRULES 20000

typedef struct Entry
{
	char		key[KEYLEN];
	bool		approved;		/* in the table */
	bool		pending;		/* learned, not yet saved */
	bool		seen;
} Entry;

typedef struct Shared
{
	LWLock	   *lock;
	TimestampTz synced;			/* last time the worker was up to date; 0 never */
	Latch	   *saver;
} Shared;

static Shared *fw;
static HTAB *rules;
static char *fw_database;
static int	fw_max_stale;
static bool reload = true;
static Oid	rules_oid = InvalidOid;
static shmem_request_hook_type prev_request;
static shmem_startup_hook_type prev_startup;

PG_FUNCTION_INFO_V1(fwtable_learn);
PG_FUNCTION_INFO_V1(fwtable_allowed);
PG_FUNCTION_INFO_V1(fwtable_changed);
void		_PG_init(void);
PGDLLEXPORT void fwtable_loader(Datum arg);
PGDLLEXPORT void fwtable_saver(Datum arg);

static void
get_key(text *t, char *key)
{
	MemSet(key, 0, KEYLEN);
	text_to_cstring_buffer(t, key, KEYLEN);
}

Datum
fwtable_learn(PG_FUNCTION_ARGS)
{
	char		key[KEYLEN];
	Entry	   *e;
	bool		found,
				wake = false;

	if (!fw)
		elog(ERROR, "fwtable is not preloaded");
	if (RecoveryInProgress())
		PG_RETURN_BOOL(false);
	get_key(PG_GETARG_TEXT_PP(0), key);

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	e = hash_search(rules, key, HASH_ENTER_NULL, &found);
	if (e && !found)
		e->approved = e->pending = false;
	if (e && !e->approved && !e->pending)
		e->pending = wake = true;
	if (wake && fw->saver)
		SetLatch(fw->saver);
	LWLockRelease(fw->lock);

	PG_RETURN_BOOL(e != NULL);
}

Datum
fwtable_allowed(PG_FUNCTION_ARGS)
{
	char		key[KEYLEN];
	Entry	   *e;
	const char *result;

	if (!fw)
		elog(ERROR, "fwtable is not preloaded");
	get_key(PG_GETARG_TEXT_PP(0), key);

	LWLockAcquire(fw->lock, LW_SHARED);
	if (fw->synced == 0)
		result = "not loaded";
	/* a dead or stuck worker must not leave deleted rules allowed */
	else if (TimestampDifferenceExceeds(fw->synced, GetCurrentTimestamp(),
										fw_max_stale))
		result = "stale";
	else
	{
		e = hash_search(rules, key, HASH_FIND, NULL);
		result = e && e->approved ? "allowed" : "blocked";
	}
	LWLockRelease(fw->lock);

	PG_RETURN_TEXT_P(cstring_to_text(result));
}

/* The invalidation is sent at commit, to standbys too. */
Datum
fwtable_changed(PG_FUNCTION_ARGS)
{
	if (!CALLED_AS_TRIGGER(fcinfo))
		elog(ERROR, "not called as a trigger");
	CacheInvalidateRelcacheByRelid(RelationGetRelid(((TriggerData *) fcinfo->context)->tg_relation));
	return PointerGetDatum(NULL);
}

static void
invalidated(Datum arg, Oid relid)
{
	if (relid == InvalidOid || relid == rules_oid)
		reload = true;
}

static void
begin(void)
{
	SetCurrentStatementStartTimestamp();
	StartTransactionCommand();
	SPI_connect();
	PushActiveSnapshot(GetTransactionSnapshot());
}

static void
end(void)
{
	PopActiveSnapshot();
	SPI_finish();
	CommitTransactionCommand();
}

static void
save_learned(void)
{
	HASH_SEQ_STATUS seq;
	Entry	   *e;
	char	  (*keys)[KEYLEN] = palloc(MAXRULES * KEYLEN);
	int			n = 0;
	Oid			type = TEXTOID;

	LWLockAcquire(fw->lock, LW_SHARED);
	hash_seq_init(&seq, rules);
	while ((e = hash_seq_search(&seq)) != NULL)
		if (e->pending && n < MAXRULES)
			memcpy(keys[n++], e->key, KEYLEN);
	LWLockRelease(fw->lock);

	if (n > 0)
	{
		begin();
		for (int i = 0; i < n; i++)
		{
			Datum		value = CStringGetTextDatum(keys[i]);

			SPI_execute_with_args("INSERT INTO fwtable.rules VALUES ($1) ON CONFLICT DO NOTHING",
								  1, &type, &value, NULL, false, 0);
		}
		end();

		/* clear at once: saving again could undo a delete made meanwhile */
		LWLockAcquire(fw->lock, LW_EXCLUSIVE);
		for (int i = 0; i < n; i++)
			if ((e = hash_search(rules, keys[i], HASH_FIND, NULL)) != NULL)
				e->pending = false;
		LWLockRelease(fw->lock);
	}
	pfree(keys);
}

static void
load(void)
{
	HASH_SEQ_STATUS seq;
	Entry	   *e;

	if (SPI_execute("SELECT key FROM fwtable.rules", true, 0) != SPI_OK_SELECT)
		elog(ERROR, "fwtable: cannot read the rules");

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	hash_seq_init(&seq, rules);
	while ((e = hash_seq_search(&seq)) != NULL)
		e->seen = false;
	for (uint64 i = 0; i < SPI_processed; i++)
	{
		char		key[KEYLEN] = {0};
		bool		found;

		strlcpy(key, SPI_getvalue(SPI_tuptable->vals[i],
								  SPI_tuptable->tupdesc, 1), KEYLEN);
		e = hash_search(rules, key, HASH_ENTER_NULL, &found);
		if (!e)
			continue;
		if (!found)
			e->pending = false;
		e->approved = e->seen = true;
	}
	hash_seq_init(&seq, rules);
	while ((e = hash_seq_search(&seq)) != NULL)
		if (!e->seen)
		{
			e->approved = false;
			if (!e->pending)
				hash_search(rules, e->key, HASH_REMOVE, NULL);
		}
	LWLockRelease(fw->lock);
}

static void
start_worker(void)
{
	pqsignal(SIGHUP, SignalHandlerForConfigReload);
	pqsignal(SIGTERM, die);
	BackgroundWorkerUnblockSignals();
	BackgroundWorkerInitializeConnection(fw_database, NULL, 0);
	SetConfigOption("lock_timeout", "1s", PGC_SUSET, PGC_S_OVERRIDE);
}

static bool
table_exists(void)
{
	MemoryContext old = CurrentMemoryContext;
	Oid			schema;
	bool		there;

	begin();					/* also reads pending invalidations */
	schema = get_namespace_oid("fwtable", true);
	there = OidIsValid(schema) &&
		OidIsValid(rules_oid = get_relname_relid("rules", schema));
	end();
	MemoryContextSwitchTo(old);
	return there;
}

static void
nap(void)
{
	(void) WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH,
					 1000, PG_WAIT_EXTENSION);
	ResetLatch(MyLatch);
	CHECK_FOR_INTERRUPTS();
}

/* Only reads, so nothing a writer does can hold it up for long. */
void
fwtable_loader(Datum arg)
{
	bool		complained = false;

	start_worker();
	CacheRegisterRelcacheCallback(invalidated, (Datum) 0);

	for (;;)
	{
		if (!table_exists())
		{
			if (!complained)
				ereport(LOG, (errmsg("fwtable: database \"%s\" has no fwtable.rules; run CREATE EXTENSION there",
									 fw_database)));
			complained = true;
		}
		else
		{
			begin();
			if (reload)
			{
				reload = false;
				load();
			}
			end();
			LWLockAcquire(fw->lock, LW_EXCLUSIVE);
			fw->synced = GetCurrentTimestamp();
			LWLockRelease(fw->lock);
		}
		nap();
	}
}

/* Runs on a primary only.  If it fails, only learning is delayed. */
void
fwtable_saver(Datum arg)
{
	start_worker();
	/* never wait for a standby */
	SetConfigOption("synchronous_commit", "local", PGC_SUSET, PGC_S_OVERRIDE);
	fw->saver = MyLatch;

	for (;;)
	{
		if (table_exists())
			save_learned();
		nap();
	}
}

static void
request(void)
{
	if (prev_request)
		prev_request();
	RequestAddinShmemSpace(MAXALIGN(sizeof(Shared)) +
						   hash_estimate_size(MAXRULES, sizeof(Entry)));
	RequestNamedLWLockTranche("fwtable", 1);
}

static void
startup(void)
{
	HASHCTL		info = {.keysize = KEYLEN,.entrysize = sizeof(Entry)};
	bool		found;

	if (prev_startup)
		prev_startup();
	LWLockAcquire(AddinShmemInitLock, LW_EXCLUSIVE);
	fw = ShmemInitStruct("fwtable", sizeof(Shared), &found);
	if (!found)
	{
		fw->lock = &GetNamedLWLockTranche("fwtable")->lock;
		fw->synced = 0;
		fw->saver = NULL;
	}
	rules = ShmemInitHash("fwtable rules", MAXRULES,
#if PG_VERSION_NUM < 190000
						  MAXRULES,
#endif
						  &info, HASH_ELEM | HASH_STRINGS);
	LWLockRelease(AddinShmemInitLock);
}

void
_PG_init(void)
{
	BackgroundWorker worker = {0};

	if (!process_shared_preload_libraries_in_progress)
		return;
	DefineCustomStringVariable("fwtable.database", "Database holding the rules.",
							   NULL, &fw_database, "postgres",
							   PGC_POSTMASTER, 0, NULL, NULL, NULL);
	DefineCustomIntVariable("fwtable.max_stale", "Block if not refreshed for this long.",
							NULL, &fw_max_stale, 10000, 1000, 600000,
							PGC_SIGHUP, GUC_UNIT_MS, NULL, NULL, NULL);
	prev_request = shmem_request_hook;
	shmem_request_hook = request;
	prev_startup = shmem_startup_hook;
	shmem_startup_hook = startup;

	worker.bgw_flags = BGWORKER_SHMEM_ACCESS | BGWORKER_BACKEND_DATABASE_CONNECTION;
	worker.bgw_restart_time = 5;
	strcpy(worker.bgw_library_name, "fwtable");
	worker.bgw_start_time = BgWorkerStart_ConsistentState;
	strcpy(worker.bgw_function_name, "fwtable_loader");
	strcpy(worker.bgw_name, "fwtable loader");
	strcpy(worker.bgw_type, "fwtable loader");
	RegisterBackgroundWorker(&worker);
	/* after promotion, on a standby */
	worker.bgw_start_time = BgWorkerStart_RecoveryFinished;
	strcpy(worker.bgw_function_name, "fwtable_saver");
	strcpy(worker.bgw_name, "fwtable saver");
	strcpy(worker.bgw_type, "fwtable saver");
	RegisterBackgroundWorker(&worker);
}
