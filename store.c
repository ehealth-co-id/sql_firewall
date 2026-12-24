/*-------------------------------------------------------------------------
 *
 * store.c
 *		Rules in shared memory.
 *
 * Lookups read only this.  Approved and refused rules are a copy of the table,
 * loaded by the worker in worker.c, and learned rules wait here to be saved to
 * it.  Statements without a rule, observed or pending, are kept apart, so that
 * they can never take the room of rules.  They too are saved to the table.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "access/xlog.h"
#include "mb/pg_wchar.h"
#include "miscadmin.h"
#include "storage/ipc.h"
#include "storage/lwlock.h"
#include "storage/shmem.h"
#include "utils/builtins.h"
#include "utils/hsearch.h"
#include "utils/timestamp.h"

#include "sql_firewall.h"
#include "fwtree.h"

typedef struct FwShared
{
	LWLock	   *lock;			/* protects the hash tables and the counts */
	int			count[FW_REFUSED + 1];	/* rules of each FwStatus */
	int			unsaved;		/* learned entries not yet inserted */
	int			seen;			/* entries of fw_seen */
	int			unsaved_seen;
	int			objects;		/* entries of fw_objects */
	int			unsaved_objects;
	int			columns;		/* entries of fw_columns */
	int			unsaved_columns;
	pg_atomic_uint64 synced;	/* when the rules were last current; 0 never */
	pg_atomic_uint64 full_warned;	/* last warning that the rules are full */
	pg_atomic_uint64 module_warned; /* or that there is no rules module */
	pg_atomic_uint64 warnings;
	pg_atomic_uint64 errors;
	uint64		recorded;		/* entries ever put in recent[] */
	pg_atomic_uint64 generation;	/* how often the rules were loaded */
	pg_atomic_uint64 objects_generation;	/* changes to known objects */
	pg_atomic_uint32 trees_ready;	/* the table has a column for them */
	int			tree_chunks;	/* entries of fw_trees */
	NameData	check_names[FW_MODULE_CHECKS];	/* of rules modules */
	FwRecent	recent[FW_MAX_RECENT];
} FwShared;

static FwShared *fw = NULL;
static HTAB *fw_rules = NULL;
static HTAB *fw_objects = NULL;
static HTAB *fw_columns = NULL;
static HTAB *fw_seen = NULL;
static HTAB *fw_counts = NULL;
static HTAB *fw_trees = NULL;

/*
 * Trees wait here for the saver, in pieces, as most are small and a few large.
 * The room is fixed: a tree that finds none is made again another time.
 */
#define TREE_CHUNK		1024
#define TREE_CHUNKS		4096

typedef struct TreeKey
{
	FwKey		key;
	int32		chunk;
} TreeKey;

typedef struct TreeEntry
{
	TreeKey		key;			/* must be first */
	int32		len;			/* of the whole tree */
	char		data[TREE_CHUNK];
} TreeEntry;

#define TREE_PIECES(len)	Max(1, ((len) + TREE_CHUNK - 1) / TREE_CHUNK)

/* and room for one entry per check for those that don't fit */
#define COUNT_ENTRIES	(FW_MAX_COUNTS + 32)

typedef struct CountEntry
{
	FwCountKey	key;			/* must be first */
	pg_atomic_uint64 count;
} CountEntry;

typedef struct ObjectEntry
{
	FwObjectKey key;			/* must be first */
	bool		approved;		/* in the table */
	bool		saved;			/* learned, and already inserted */
	bool		seen;			/* used by fw_store_load_objects() */
	bool		sealed;
	bool		templated;
} ObjectEntry;

typedef struct ColumnEntry
{
	FwColumnKey key;			/* must be first */
	bool		approved;		/* in the table */
	bool		saved;			/* learned, and already saved */
	bool		seen;			/* used by fw_store_load_columns() */
} ColumnEntry;

static void objects_changed(void);

static Size
entry_size(void)
{
	return MAXALIGN(offsetof(FwEntry, query) + fw_query_size);
}

static Size
seen_size(void)
{
	return MAXALIGN(offsetof(FwSeen, data) + fw_query_size + FW_USES_LEN);
}

static long
table_size(void)
{
	return (long) fw_max_rules + FW_MAX_REFUSED;
}

void
fw_store_shmem_request(void)
{
	RequestAddinShmemSpace(add_size(MAXALIGN(sizeof(FwShared)),
									hash_estimate_size(table_size(),
													   entry_size())));
	RequestAddinShmemSpace(hash_estimate_size(FW_MAX_OBJECTS,
											  sizeof(ObjectEntry)));
	RequestAddinShmemSpace(hash_estimate_size(FW_MAX_COLUMNS,
											  sizeof(ColumnEntry)));
	RequestAddinShmemSpace(hash_estimate_size(FW_MAX_SEEN, seen_size()));
	RequestAddinShmemSpace(hash_estimate_size(COUNT_ENTRIES,
											  sizeof(CountEntry)));
	RequestAddinShmemSpace(hash_estimate_size(TREE_CHUNKS, sizeof(TreeEntry)));
	RequestNamedLWLockTranche("sql_firewall", 1);
}

void
fw_store_shmem_startup(void)
{
	HASHCTL		info = {
		.keysize = sizeof(FwKey),
		.entrysize = entry_size()
	};
	bool		found;

	LWLockAcquire(AddinShmemInitLock, LW_EXCLUSIVE);

	fw = ShmemInitStruct("sql_firewall", sizeof(FwShared), &found);
	if (!found)
	{
		memset(fw, 0, sizeof(*fw));
		fw->lock = &GetNamedLWLockTranche("sql_firewall")->lock;
		pg_atomic_init_u64(&fw->synced, 0);
		pg_atomic_init_u64(&fw->full_warned, 0);
		pg_atomic_init_u64(&fw->module_warned, 0);
		pg_atomic_init_u64(&fw->warnings, 0);
		pg_atomic_init_u64(&fw->errors, 0);
		pg_atomic_init_u64(&fw->generation, 1);
		pg_atomic_init_u64(&fw->objects_generation, 1);
		pg_atomic_init_u32(&fw->trees_ready, 0);
	}
	fw_rules = ShmemInitHash("sql_firewall rules", table_size(),
#if PG_VERSION_NUM < 190000
							 table_size(),	/* initial size */
#endif
							 &info, HASH_ELEM | HASH_BLOBS);
	info.keysize = sizeof(FwObjectKey);
	info.entrysize = sizeof(ObjectEntry);
	fw_objects = ShmemInitHash("sql_firewall objects", FW_MAX_OBJECTS,
#if PG_VERSION_NUM < 190000
							   FW_MAX_OBJECTS,
#endif
							   &info, HASH_ELEM | HASH_BLOBS);
	info.keysize = sizeof(FwKey);
	info.entrysize = seen_size();
	fw_seen = ShmemInitHash("sql_firewall statements", FW_MAX_SEEN,
#if PG_VERSION_NUM < 190000
							FW_MAX_SEEN,
#endif
							&info, HASH_ELEM | HASH_BLOBS);
	info.keysize = sizeof(FwColumnKey);
	info.entrysize = sizeof(ColumnEntry);
	fw_columns = ShmemInitHash("sql_firewall columns", FW_MAX_COLUMNS,
#if PG_VERSION_NUM < 190000
							   FW_MAX_COLUMNS,
#endif
							   &info, HASH_ELEM | HASH_BLOBS);
	info.keysize = sizeof(FwCountKey);
	info.entrysize = sizeof(CountEntry);
	fw_counts = ShmemInitHash("sql_firewall counts", COUNT_ENTRIES,
#if PG_VERSION_NUM < 190000
							  COUNT_ENTRIES,
#endif
							  &info, HASH_ELEM | HASH_BLOBS);
	info.keysize = sizeof(TreeKey);
	info.entrysize = sizeof(TreeEntry);
	fw_trees = ShmemInitHash("sql_firewall trees", TREE_CHUNKS,
#if PG_VERSION_NUM < 190000
							 TREE_CHUNKS,
#endif
							 &info, HASH_ELEM | HASH_BLOBS);

	LWLockRelease(AddinShmemInitLock);
}

void
fw_require_loaded(void)
{
	if (!fw || !fw_rules)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("sql_firewall must be loaded via shared_preload_libraries"),
				 errhint("Add sql_firewall to shared_preload_libraries and restart the server.")));
}

/* For functions that need their caller to hold the lock. */
#define ASSERT_LOCKED()		Assert(LWLockHeldByMe(fw->lock))
#define ASSERT_EXCLUSIVE()	Assert(LWLockHeldByMeInMode(fw->lock, LW_EXCLUSIVE))

/* ---------------- entries; the caller holds the lock exclusively ---------------- */

static void
set_text(FwEntry *entry, const char *query, int len, int encoding)
{
	ASSERT_EXCLUSIVE();
	entry->encoding = encoding;
	len = pg_encoding_mbcliplen(encoding, query, len, fw_query_size - 1);
	memcpy(entry->query, query, len);
	entry->query[len] = '\0';
}

static void
set_status(FwEntry *entry, FwStatus status)
{
	ASSERT_EXCLUSIVE();
	if (entry->status == FW_LEARNED && !entry->saved)
		fw->unsaved--;
	fw->count[entry->status]--;
	entry->status = status;
	entry->saved = false;
	fw->count[status]++;
	if (status == FW_LEARNED)
		fw->unsaved++;
}

static void
remove_seen(FwSeen *seen)
{
	ASSERT_EXCLUSIVE();
	if (!seen->saved)
		fw->unsaved_seen--;
	fw->seen--;
	hash_search(fw_seen, &seen->key, HASH_REMOVE, NULL);
}

/* A statement that has a rule is no longer one without. */
static FwEntry *
new_entry(const FwKey *key, FwStatus status, const char *query, int len,
		  int encoding)
{
	bool		found;
	FwEntry    *entry = hash_search(fw_rules, key, HASH_ENTER, &found);
	FwSeen	   *seen = hash_search(fw_seen, key, HASH_FIND, NULL);

	ASSERT_EXCLUSIVE();
	Assert(!found);
	entry->status = status;
	entry->saved = false;
	entry->seen = false;
	entry->has_tree = seen && seen->has_tree;
	pg_atomic_init_u64(&entry->calls, 0);
	entry->checks = 0;
	memset(&entry->split, 0, sizeof(entry->split));
	entry->day = 0;
	fw->count[status]++;
	if (status == FW_LEARNED)
		fw->unsaved++;
	set_text(entry, query, len, encoding);
	if (seen)
	{
		pg_atomic_write_u64(&entry->calls, pg_atomic_read_u64(&seen->calls));
		remove_seen(seen);
	}
	return entry;
}

static void
remove_entry(FwEntry *entry)
{
	ASSERT_EXCLUSIVE();
	if (entry->status == FW_LEARNED && !entry->saved)
		fw->unsaved--;
	fw->count[entry->status]--;
	hash_search(fw_rules, &entry->key, HASH_REMOVE, NULL);
}

/* Room for one more rule? */
static bool
is_full(void)
{
	ASSERT_LOCKED();
	return fw->count[FW_APPROVED] + fw->count[FW_LEARNED] >= fw_max_rules;
}

/* Is this a copy of a row, which only loading may change or remove? */
static bool
is_loaded(FwStatus status)
{
	return status == FW_APPROVED || status == FW_REFUSED;
}

/* ---------------- lookups and changes ---------------- */

/* May the statement run?  Counts the call. */
FwCheck
fw_store_check(const FwKey *key)
{
	TimestampTz synced = (TimestampTz) pg_atomic_read_u64(&fw->synced);
	FwEntry    *entry;
	FwCheck		result = FW_NO_RULE;

	/* a dead or stuck worker must not leave deleted rules allowed */
	if (synced == 0 ||
		TimestampDifferenceExceeds(synced, GetCurrentTimestamp(), FW_MAX_STALE))
		return FW_NOT_LOADED;

	LWLockAcquire(fw->lock, LW_SHARED);
	entry = hash_search(fw_rules, key, HASH_FIND, NULL);
	if (entry)
	{
		if (entry->status == FW_APPROVED)
			result = FW_ALLOWED;
		else if (entry->status == FW_REFUSED)
			result = FW_IS_REFUSED;
		pg_atomic_fetch_add_u64(&entry->calls, 1);
	}
	LWLockRelease(fw->lock);

	return result;
}

/*
 * Give each of a rules module's checks a flag, the same one for a name in every
 * session until a restart, and note the name for processes without the module.
 * Returns false if there are none left.
 */
bool
fw_store_name_checks(const char *const *names, uint32 *flags)
{
	bool		fits = true;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	for (int i = 0; names[i] && fits; i++)
	{
		int			slot = 0;

		while (slot < FW_MODULE_CHECKS &&
			   NameStr(fw->check_names[slot])[0] != '\0' &&
			   strcmp(NameStr(fw->check_names[slot]), names[i]) != 0)
			slot++;
		fits = slot < FW_MODULE_CHECKS;
		if (fits)
		{
			namestrcpy(&fw->check_names[slot], names[i]);
			flags[i] = FW_MODULE_CHECK(slot);
		}
	}
	LWLockRelease(fw->lock);
	return fits;
}

/* Set before the check first fires, and then never changed: needs no lock. */
const char *
fw_store_check_name(int i)
{
	return fw ? NameStr(fw->check_names[i]) : "";
}

/*
 * Copy a statement of any status.  uses, of FW_USES_LEN bytes, is set only for
 * one without a rule; otherwise it comes out empty.
 */
bool
fw_store_find(const FwKey *key, char **query, int *encoding, uint32 *checks,
			  char *uses, FwSplit *split)
{
	FwEntry    *entry;
	FwSeen	   *seen = NULL;

	*checks = 0;
	memset(uses, 0, FW_USES_LEN);
	memset(split, 0, sizeof(*split));

	LWLockAcquire(fw->lock, LW_SHARED);
	entry = hash_search(fw_rules, key, HASH_FIND, NULL);
	if (entry)
	{
		*query = pstrdup(entry->query);
		*encoding = entry->encoding;
		*checks = entry->checks;
		*split = entry->split;
	}
	else if ((seen = hash_search(fw_seen, key, HASH_FIND, NULL)))
	{
		*query = pstrdup(seen->data);
		*encoding = seen->encoding;
		*checks = seen->checks;
		*split = seen->split;
		memcpy(uses, FW_SEEN_USES(seen), FW_USES_LEN);
	}
	LWLockRelease(fw->lock);

	return entry != NULL || seen != NULL;
}

/* Is there room to approve this rule? */
bool
fw_store_has_room(const FwKey *key)
{
	FwEntry    *entry;
	bool		room;

	LWLockAcquire(fw->lock, LW_SHARED);
	entry = hash_search(fw_rules, key, HASH_FIND, NULL);
	/* a refused statement has none of the room for rules */
	room = (entry && entry->status != FW_REFUSED) || !is_full();
	LWLockRelease(fw->lock);

	return room;
}

/*
 * Queue a rule for saving.  Returns false if there is no room.  A rule learned
 * again before it has been loaded is saved again, in case its row is gone.  A
 * refused one is not learned.
 */
bool
fw_store_learn(const FwKey *key, const char *query, int encoding,
			   uint32 checks, const FwSplit *split)
{
	FwEntry    *entry;
	bool		room = true;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	entry = hash_search(fw_rules, key, HASH_FIND, NULL);
	if (entry && is_loaded(entry->status))
		;
	else if (entry)
	{
		set_status(entry, FW_LEARNED);
		entry->checks |= checks;
		entry->split = *split;
	}
	else if (is_full())
		room = false;
	else
	{
		entry = new_entry(key, FW_LEARNED, query, strlen(query), encoding);
		entry->checks = checks;
		entry->split = *split;
	}
	LWLockRelease(fw->lock);

	return room;
}

/* ---------------- statements without a rule ---------------- */

static bool
has_role(const FwSeen *seen, const NameData *role)
{
	for (int i = 0; i < seen->nroles; i++)
		if (strcmp(NameStr(seen->roles[i]), NameStr(*role)) == 0)
			return true;
	return false;
}

/* Assessed once is enough: then its checks are known. */
static uint32
merge_checks(uint32 seen, uint32 checks)
{
	return ((seen | checks) & ~FW_TRAIT_UNASSESSED) |
		(seen & checks & FW_TRAIT_UNASSESSED);
}

/* Would noting this again change anything but the count of calls? */
static bool
is_news(const FwSeen *seen, FwStatus status, int32 day, uint32 checks,
		const NameData *role)
{
	return seen->day != day ||
		merge_checks(seen->checks, checks) != seen->checks ||
		(status == FW_PENDING && seen->status == FW_OBSERVED) ||
		(seen->nroles < FW_MAX_ROLES && !has_role(seen, role));
}

/*
 * Make room by forgetting one that the table has; on a standby, which saves
 * nothing, any one.  Returns false if none.
 */
static bool
evict_seen(void)
{
	HASH_SEQ_STATUS seq;
	FwSeen	   *seen;

	ASSERT_EXCLUSIVE();
	hash_seq_init(&seq, fw_seen);
	while ((seen = hash_seq_search(&seq)) != NULL)
		if (seen->saved || RecoveryInProgress())
		{
			hash_seq_term(&seq);
			remove_seen(seen);
			return true;
		}
	return false;
}

/*
 * For a statement seen before: if noting it again would change nothing but the
 * count of its calls, count this one and return true.
 */
bool
fw_store_seen_again(const FwKey *key, FwStatus status, uint32 checks,
					const NameData *role)
{
	int32		day = (int32) (GetCurrentTimestamp() / USECS_PER_DAY);
	FwSeen	   *seen;
	bool		again = false;

	LWLockAcquire(fw->lock, LW_SHARED);
	seen = hash_search(fw_seen, key, HASH_FIND, NULL);
	if (seen && !is_news(seen, status, day, checks, role))
	{
		pg_atomic_fetch_add_u64(&seen->calls, 1);
		again = true;
	}
	LWLockRelease(fw->lock);

	return again;
}

/*
 * Note a statement that ran without a rule, or was rejected.  Returns true if
 * it was not in shared memory yet.
 */
bool
fw_store_see(const FwKey *key, FwStatus status, const char *query,
			 int encoding, uint32 checks, const char *uses, int uses_len,
			 const NameData *role, const FwSplit *split)
{
	int32		day = (int32) (GetCurrentTimestamp() / USECS_PER_DAY);
	FwSeen	   *seen;
	bool		found;
	bool		done = false;
	bool		is_new = false;

	Assert(status == FW_OBSERVED || status == FW_PENDING);
	Assert(uses_len < FW_USES_LEN);

	/* mostly there is nothing new, which needs no exclusive lock */
	LWLockAcquire(fw->lock, LW_SHARED);
	if (hash_search(fw_rules, key, HASH_FIND, NULL))
		done = true;
	else if ((seen = hash_search(fw_seen, key, HASH_FIND, NULL)) &&
			 !is_news(seen, status, day, checks, role))
	{
		pg_atomic_fetch_add_u64(&seen->calls, 1);
		done = true;
	}
	LWLockRelease(fw->lock);
	if (done)
		return false;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	if (hash_search(fw_rules, key, HASH_FIND, NULL) == NULL)
	{
		seen = hash_search(fw_seen, key, HASH_FIND, NULL);
		if (!seen && (fw->seen < FW_MAX_SEEN || evict_seen()))
		{
			int			len = pg_encoding_mbcliplen(encoding, query,
													strlen(query),
													fw_query_size - 1);

			seen = hash_search(fw_seen, key, HASH_ENTER, &found);
			seen->status = status;
			seen->saved = false;
			seen->has_tree = false;
			seen->day = day;
			seen->nroles = 0;
			seen->checks = checks;
			seen->split = *split;
			pg_atomic_init_u64(&seen->calls, 0);
			seen->encoding = encoding;
			memcpy(seen->data, query, len);
			seen->data[len] = '\0';
			fw->seen++;
			fw->unsaved_seen++;
			is_new = true;
		}
		if (seen)
		{
			if (!is_new && is_news(seen, status, day, checks, role) && seen->saved)
			{
				seen->saved = false;
				fw->unsaved_seen++;
			}
			if (status == FW_PENDING)
				seen->status = FW_PENDING;
			seen->day = day;
			seen->checks = merge_checks(seen->checks, checks);
			if (seen->nroles < FW_MAX_ROLES && !has_role(seen, role))
				seen->roles[seen->nroles++] = *role;
			memset(FW_SEEN_USES(seen), 0, FW_USES_LEN);
			memcpy(FW_SEEN_USES(seen), uses, uses_len);
			pg_atomic_fetch_add_u64(&seen->calls, 1);
		}
	}
	LWLockRelease(fw->lock);

	return is_new;
}

/* The checks noted for a statement without a rule, to report each once. */
uint32
fw_store_seen_checks(const FwKey *key)
{
	FwSeen	   *seen;
	uint32		checks = 0;

	LWLockAcquire(fw->lock, LW_SHARED);
	seen = hash_search(fw_seen, key, HASH_FIND, NULL);
	if (seen)
		checks = seen->checks;
	LWLockRelease(fw->lock);

	return checks;
}

/* Copy up to limit statements that need saving. */
int
fw_store_unsaved_seen(FwSeen **copies, int limit)
{
	HASH_SEQ_STATUS seq;
	FwSeen	   *seen;
	int			n = 0;

	LWLockAcquire(fw->lock, LW_SHARED);
	hash_seq_init(&seq, fw_seen);
	while ((seen = hash_seq_search(&seq)) != NULL)
	{
		if (seen->saved)
			continue;
		copies[n] = palloc(seen_size());
		memcpy(copies[n], seen, seen_size());
		if (++n == limit)
		{
			hash_seq_term(&seq);
			break;
		}
	}
	LWLockRelease(fw->lock);

	return n;
}

/* They have been committed to the table, unless there is news since. */
void
fw_store_saved_seen(FwSeen *const *copies, int count)
{
	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	for (int i = 0; i < count; i++)
	{
		const FwSeen *copy = copies[i];
		FwSeen	   *seen = hash_search(fw_seen, &copy->key, HASH_FIND, NULL);

		if (seen && !seen->saved && seen->status == copy->status &&
			seen->day == copy->day && seen->nroles == copy->nroles &&
			seen->checks == copy->checks)
		{
			seen->saved = true;
			fw->unsaved_seen--;
		}
	}
	LWLockRelease(fw->lock);
}

/*
 * Forget a statement, or with key NULL all of them, except what is loaded from
 * the table.  Returns true if anything was forgotten.
 */
bool
fw_store_forget(const FwKey *key)
{
	HASH_SEQ_STATUS seq;
	FwEntry    *entry;
	FwSeen	   *seen;
	bool		forgot = false;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	hash_seq_init(&seq, fw_rules);
	while ((entry = hash_seq_search(&seq)) != NULL)
		if (!is_loaded(entry->status) &&
			(!key || memcmp(key, &entry->key, sizeof(FwKey)) == 0))
		{
			remove_entry(entry);
			forgot = true;
		}
	hash_seq_init(&seq, fw_seen);
	while ((seen = hash_seq_search(&seq)) != NULL)
		if (!key || memcmp(key, &seen->key, sizeof(FwKey)) == 0)
		{
			remove_seen(seen);
			forgot = true;
		}
	LWLockRelease(fw->lock);

	return forgot;
}

/* ---------------- the workers ---------------- */

bool
fw_store_has_unsaved(void)
{
	bool		result;

	LWLockAcquire(fw->lock, LW_SHARED);
	result = fw->unsaved > 0 || fw->unsaved_objects > 0 ||
		fw->unsaved_columns > 0 || fw->unsaved_seen > 0;
	LWLockRelease(fw->lock);

	return result;
}

/* Copy up to limit learned rules that need saving. */
int
fw_store_unsaved(FwRule *rules, int limit)
{
	HASH_SEQ_STATUS seq;
	FwEntry    *entry;
	int			n = 0;

	LWLockAcquire(fw->lock, LW_SHARED);
	hash_seq_init(&seq, fw_rules);
	while ((entry = hash_seq_search(&seq)) != NULL)
	{
		if (entry->status != FW_LEARNED || entry->saved)
			continue;
		rules[n].key = entry->key;
		rules[n].encoding = entry->encoding;
		rules[n].checks = entry->checks;
		rules[n].split = entry->split;
		rules[n].query = pstrdup(entry->query);
		rules[n].query_len = strlen(entry->query);
		if (++n == limit)
		{
			hash_seq_term(&seq);
			break;
		}
	}
	LWLockRelease(fw->lock);

	return n;
}

/* The rules have been committed to the table. */
void
fw_store_saved(const FwRule *rules, int count)
{
	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	for (int i = 0; i < count; i++)
	{
		FwEntry    *entry = hash_search(fw_rules, &rules[i].key, HASH_FIND,
										NULL);

		if (entry && entry->status == FW_LEARNED && !entry->saved)
		{
			entry->saved = true;
			fw->unsaved--;
		}
	}
	LWLockRelease(fw->lock);
}

/*
 * Make the approved and refused rules those of the table.  Call counts and
 * learned rules are kept.  Returns the number of rules that did not fit.
 */
uint32
fw_store_load(const FwRule *rules, uint64 count)
{
	HASH_SEQ_STATUS seq;
	FwEntry    *entry;
	uint32		dropped = 0;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);

	/* first remove what is gone, to make room */
	hash_seq_init(&seq, fw_rules);
	while ((entry = hash_seq_search(&seq)) != NULL)
		entry->seen = false;
	for (uint64 i = 0; i < count; i++)
		if ((entry = hash_search(fw_rules, &rules[i].key, HASH_FIND, NULL)))
			entry->seen = true;
	hash_seq_init(&seq, fw_rules);
	while ((entry = hash_seq_search(&seq)) != NULL)
		if (is_loaded(entry->status) && !entry->seen)
			remove_entry(entry);

	for (uint64 i = 0; i < count; i++)
	{
		const FwRule *rule = &rules[i];
		FwStatus	status = rule->refused ? FW_REFUSED : FW_APPROVED;

		entry = hash_search(fw_rules, &rule->key, HASH_FIND, NULL);
		/* refused rows and rules are limited separately */
		if ((!entry || (entry->status == FW_REFUSED) != rule->refused) &&
			(rule->refused ? fw->count[FW_REFUSED] >= FW_MAX_REFUSED :
			 is_full()))
		{
			/* what it was before must not stay */
			if (entry)
				remove_entry(entry);
			dropped++;
			continue;
		}
		if (!entry)
			entry = new_entry(&rule->key, status, rule->query, rule->query_len,
							  rule->encoding);
		else
		{
			set_status(entry, status);
			set_text(entry, rule->query, rule->query_len, rule->encoding);
		}
		entry->checks = rule->checks;
		entry->split = rule->split;
		entry->day = rule->day;
		entry->has_tree = rule->has_tree;
	}

	pg_atomic_fetch_add_u64(&fw->generation, 1);
	LWLockRelease(fw->lock);

	return dropped;
}

/* ---------------- known objects ---------------- */

void
fw_object_key(FwObjectKey *key, const FwKey *owner, FwAction action,
			  const char *name)
{
	memset(key, 0, sizeof(*key));
	key->dbname = owner->dbname;
	key->rolename = owner->rolename;
	key->action = action;
	/* the name itself: hashing it cryptographically costs far more */
	strlcpy(key->name, name, sizeof(key->name));
}

/* The caller holds the lock exclusively; NULL if there is no room. */
static ObjectEntry *
new_object(const FwObjectKey *key)
{
	ObjectEntry *entry;

	ASSERT_EXCLUSIVE();
	if (fw->objects >= FW_MAX_OBJECTS)
		return NULL;
	entry = hash_search(fw_objects, key, HASH_ENTER, NULL);
	entry->approved = entry->saved = entry->seen = false;
	entry->sealed = entry->templated = false;
	fw->objects++;
	return entry;
}

/* Queue an object for saving.  Returns false if there is no room. */
bool
fw_store_learn_object(const FwObjectKey *key)
{
	ObjectEntry *entry;
	bool		known;
	bool		room = true;

	/* mostly it is already known, which needs no exclusive lock */
	LWLockAcquire(fw->lock, LW_SHARED);
	entry = hash_search(fw_objects, key, HASH_FIND, NULL);
	known = entry && entry->approved;
	LWLockRelease(fw->lock);
	if (known)
		return true;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	entry = hash_search(fw_objects, key, HASH_FIND, NULL);
	if (!entry)
	{
		if (new_object(key))
			fw->unsaved_objects++;
		else
			room = false;
	}
	else if (!entry->approved && entry->saved)
	{
		/* saved but not loaded yet: its row may be gone, so save again */
		entry->saved = false;
		fw->unsaved_objects++;
	}
	objects_changed();
	LWLockRelease(fw->lock);

	return room;
}

int
fw_store_unsaved_objects(FwObject *objects, int limit)
{
	HASH_SEQ_STATUS seq;
	ObjectEntry *entry;
	int			n = 0;

	LWLockAcquire(fw->lock, LW_SHARED);
	hash_seq_init(&seq, fw_objects);
	while ((entry = hash_seq_search(&seq)) != NULL)
	{
		if (entry->approved || entry->saved)
			continue;
		objects[n].key = entry->key;
		if (++n == limit)
		{
			hash_seq_term(&seq);
			break;
		}
	}
	LWLockRelease(fw->lock);

	return n;
}

void
fw_store_saved_objects(const FwObject *objects, int count)
{
	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	for (int i = 0; i < count; i++)
	{
		ObjectEntry *entry = hash_search(fw_objects, &objects[i].key,
										 HASH_FIND, NULL);

		if (entry && !entry->approved && !entry->saved)
		{
			entry->saved = true;
			fw->unsaved_objects--;
		}
	}
	LWLockRelease(fw->lock);
}

/* Which of these are known, and of those, which are sealed? */
void
fw_store_objects_known(const FwObjectKey *keys, int count, bool *known,
					   bool *sealed, bool *templated)
{
	LWLockAcquire(fw->lock, LW_SHARED);
	for (int i = 0; i < count; i++)
	{
		ObjectEntry *entry = hash_search(fw_objects, &keys[i], HASH_FIND,
										 NULL);

		known[i] = entry != NULL;
		sealed[i] = entry != NULL && entry->sealed;
		if (templated)
			templated[i] = entry != NULL && entry->templated;
	}
	LWLockRelease(fw->lock);
}

static void
remove_object(ObjectEntry *entry)
{
	ASSERT_EXCLUSIVE();
	if (!entry->approved && !entry->saved)
		fw->unsaved_objects--;
	fw->objects--;
	hash_search(fw_objects, &entry->key, HASH_REMOVE, NULL);
}

/*
 * Make the known objects those of the table, keeping unsaved ones.  Returns the
 * number of objects that did not fit.
 */
uint32
fw_store_load_objects(const FwObject *objects, uint64 count)
{
	uint32		dropped = 0;
	HASH_SEQ_STATUS seq;
	ObjectEntry *entry;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	hash_seq_init(&seq, fw_objects);
	while ((entry = hash_seq_search(&seq)) != NULL)
		entry->seen = false;
	for (uint64 i = 0; i < count; i++)
		if ((entry = hash_search(fw_objects, &objects[i].key, HASH_FIND, NULL)))
			entry->seen = true;
	hash_seq_init(&seq, fw_objects);
	while ((entry = hash_seq_search(&seq)) != NULL)
		if (entry->approved && !entry->seen)
			remove_object(entry);

	for (uint64 i = 0; i < count; i++)
	{
		entry = hash_search(fw_objects, &objects[i].key, HASH_FIND, NULL);
		if (!entry)
			entry = new_object(&objects[i].key);
		if (!entry)
		{
			dropped++;
			continue;
		}
		if (!entry->approved && !entry->saved)
			fw->unsaved_objects--;
		entry->approved = true;
		entry->sealed = objects[i].sealed;
		entry->templated = objects[i].templated;
	}
	objects_changed();
	LWLockRelease(fw->lock);

	return dropped;
}

/* ---------------- known columns ---------------- */

static void
column_key(FwColumnKey *key, const FwObjectKey *object, const char *column)
{
	memset(key, 0, sizeof(*key));
	key->object = *object;
	strlcpy(NameStr(key->column), column, NAMEDATALEN);
}

/* The caller holds the lock exclusively; NULL if there is no room. */
static ColumnEntry *
new_column(const FwColumnKey *key)
{
	ColumnEntry *entry;

	ASSERT_EXCLUSIVE();
	if (fw->columns >= FW_MAX_COLUMNS)
		return NULL;
	entry = hash_search(fw_columns, key, HASH_ENTER, NULL);
	entry->approved = entry->saved = entry->seen = false;
	fw->columns++;
	return entry;
}

/* Are all these columns of a table action known? */
bool
fw_store_columns_known(const FwObjectKey *object, const List *columns)
{
	ListCell   *lc;
	bool		known = true;

	LWLockAcquire(fw->lock, LW_SHARED);
	foreach(lc, columns)
	{
		FwColumnKey key;

		column_key(&key, object, lfirst(lc));
		if (!hash_search(fw_columns, &key, HASH_FIND, NULL))
		{
			known = false;
			break;
		}
	}
	LWLockRelease(fw->lock);

	return known;
}

/* Queue a column for saving.  Returns false if there is no room. */
bool
fw_store_learn_column(const FwObjectKey *object, const char *column)
{
	FwColumnKey key;
	ColumnEntry *entry;
	bool		known;
	bool		room = true;

	column_key(&key, object, column);
	LWLockAcquire(fw->lock, LW_SHARED);
	entry = hash_search(fw_columns, &key, HASH_FIND, NULL);
	known = entry && (entry->approved || !entry->saved);
	LWLockRelease(fw->lock);
	if (known)
		return true;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	entry = hash_search(fw_columns, &key, HASH_FIND, NULL);
	if (!entry)
	{
		if (new_column(&key))
			fw->unsaved_columns++;
		else
			room = false;
	}
	else if (!entry->approved && entry->saved)
	{
		/* saved but not loaded yet: it may be gone, so save again */
		entry->saved = false;
		fw->unsaved_columns++;
	}
	objects_changed();
	LWLockRelease(fw->lock);

	return room;
}

int
fw_store_unsaved_columns(FwColumn *columns, int limit)
{
	HASH_SEQ_STATUS seq;
	ColumnEntry *entry;
	int			n = 0;

	LWLockAcquire(fw->lock, LW_SHARED);
	hash_seq_init(&seq, fw_columns);
	while ((entry = hash_seq_search(&seq)) != NULL)
	{
		if (entry->approved || entry->saved)
			continue;
		columns[n].key = entry->key;
		if (++n == limit)
		{
			hash_seq_term(&seq);
			break;
		}
	}
	LWLockRelease(fw->lock);

	return n;
}

void
fw_store_saved_columns(const FwColumn *columns, int count)
{
	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	for (int i = 0; i < count; i++)
	{
		ColumnEntry *entry = hash_search(fw_columns, &columns[i].key,
										 HASH_FIND, NULL);

		if (entry && !entry->approved && !entry->saved)
		{
			entry->saved = true;
			fw->unsaved_columns--;
		}
	}
	LWLockRelease(fw->lock);
}

static void
remove_column(ColumnEntry *entry)
{
	ASSERT_EXCLUSIVE();
	if (!entry->approved && !entry->saved)
		fw->unsaved_columns--;
	fw->columns--;
	hash_search(fw_columns, &entry->key, HASH_REMOVE, NULL);
}

/*
 * Make the known columns those of the table, keeping unsaved ones.  Returns the
 * number that did not fit.
 */
uint32
fw_store_load_columns(const FwColumnKey *columns, uint64 count)
{
	HASH_SEQ_STATUS seq;
	ColumnEntry *entry;
	uint32		dropped = 0;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	hash_seq_init(&seq, fw_columns);
	while ((entry = hash_seq_search(&seq)) != NULL)
		entry->seen = false;
	for (uint64 i = 0; i < count; i++)
		if ((entry = hash_search(fw_columns, &columns[i], HASH_FIND, NULL)))
			entry->seen = true;
	hash_seq_init(&seq, fw_columns);
	while ((entry = hash_seq_search(&seq)) != NULL)
		if (entry->approved && !entry->seen)
			remove_column(entry);

	for (uint64 i = 0; i < count; i++)
	{
		entry = hash_search(fw_columns, &columns[i], HASH_FIND, NULL);
		if (!entry)
			entry = new_column(&columns[i]);
		if (!entry)
		{
			dropped++;
			continue;
		}
		if (!entry->approved && !entry->saved)
			fw->unsaved_columns--;
		entry->approved = true;
	}
	objects_changed();
	LWLockRelease(fw->lock);

	return dropped;
}

/* Forget the objects and columns that are not in the table. */
void
fw_store_forget_objects(void)
{
	HASH_SEQ_STATUS seq;
	ObjectEntry *entry;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	hash_seq_init(&seq, fw_objects);
	while ((entry = hash_seq_search(&seq)) != NULL)
		if (!entry->approved)
			remove_object(entry);
	{
		ColumnEntry *column;

		hash_seq_init(&seq, fw_columns);
		while ((column = hash_seq_search(&seq)) != NULL)
			if (!column->approved)
				remove_column(column);
	}
	objects_changed();
	LWLockRelease(fw->lock);
}

/* The approved rules are current as of now. */
void
fw_store_synced(void)
{
	pg_atomic_write_u64(&fw->synced, (uint64) GetCurrentTimestamp());
}

/* ---------------- trees ---------------- */

/* Set by the loader: before the extension is updated there is nowhere to go. */
void
fw_store_trees_ready(bool ready)
{
	pg_atomic_write_u32(&fw->trees_ready, ready);
}

bool
fw_store_records_trees(void)
{
	return fw && pg_atomic_read_u32(&fw->trees_ready) != 0;
}

static void
tree_key(TreeKey *chunk, const FwKey *key, int number)
{
	memset(chunk, 0, sizeof(*chunk));
	chunk->key = *key;
	chunk->chunk = number;
}

static TreeEntry *
tree_find(const FwKey *key, int number)
{
	TreeKey		chunk;

	tree_key(&chunk, key, number);
	return hash_search(fw_trees, &chunk, HASH_FIND, NULL);
}

/* Is there neither a tree in the statement's row nor one on its way there? */
bool
fw_store_wants_tree(const FwKey *key)
{
	FwEntry    *entry;
	FwSeen	   *seen;
	bool		has = false;

	LWLockAcquire(fw->lock, LW_SHARED);
	if ((entry = hash_search(fw_rules, key, HASH_FIND, NULL)))
		has = entry->has_tree;
	else if ((seen = hash_search(fw_seen, key, HASH_FIND, NULL)))
		has = seen->has_tree;
	if (!has)
		has = tree_find(key, 0) != NULL;
	LWLockRelease(fw->lock);

	return !has;
}

/* Queue a tree for its statement's row. */
void
fw_store_put_tree(const FwKey *key, const char *data, int len)
{
	int			pieces = TREE_PIECES(len);

	Assert(len <= FW_TREE_MAX);
	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	if (!tree_find(key, 0) && fw->tree_chunks + pieces <= TREE_CHUNKS)
		for (int i = 0; i < pieces; i++)
		{
			TreeKey		chunk;
			TreeEntry  *entry;

			tree_key(&chunk, key, i);
			entry = hash_search(fw_trees, &chunk, HASH_ENTER, NULL);
			entry->len = len;
			memcpy(entry->data, data + i * TREE_CHUNK,
				   Min(TREE_CHUNK, len - i * TREE_CHUNK));
			fw->tree_chunks++;
		}
	LWLockRelease(fw->lock);
}

bool
fw_store_has_unsaved_trees(void)
{
	bool		result;

	LWLockAcquire(fw->lock, LW_SHARED);
	result = fw->tree_chunks > 0;
	LWLockRelease(fw->lock);

	return result;
}

/* Copy up to limit trees whose statements have been saved. */
int
fw_store_unsaved_trees(FwTree *trees, int limit)
{
	HASH_SEQ_STATUS seq;
	TreeEntry  *entry;
	int			n = 0;

	LWLockAcquire(fw->lock, LW_SHARED);
	hash_seq_init(&seq, fw_trees);
	while ((entry = hash_seq_search(&seq)) != NULL)
	{
		const FwKey *key = &entry->key.key;
		FwEntry    *rule;
		FwSeen	   *seen;
		FwTree	   *tree = &trees[n];

		if (entry->key.chunk != 0)
			continue;
		rule = hash_search(fw_rules, key, HASH_FIND, NULL);
		seen = hash_search(fw_seen, key, HASH_FIND, NULL);
		if ((rule && rule->status == FW_LEARNED && !rule->saved) ||
			(seen && !seen->saved))
			continue;
		tree->key = *key;
		tree->len = entry->len;
		tree->data = palloc(Max(entry->len, 1));
		for (int i = 0; i < TREE_PIECES(entry->len); i++)
		{
			TreeEntry  *piece = i == 0 ? entry : tree_find(key, i);

			memcpy(tree->data + i * TREE_CHUNK, piece->data,
				   Min(TREE_CHUNK, entry->len - i * TREE_CHUNK));
		}
		if (++n == limit)
		{
			hash_seq_term(&seq);
			break;
		}
	}
	LWLockRelease(fw->lock);

	return n;
}

/* The trees have been committed to the table. */
void
fw_store_saved_trees(const FwTree *trees, int count)
{
	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	for (int i = 0; i < count; i++)
	{
		const FwKey *key = &trees[i].key;
		FwEntry    *rule = hash_search(fw_rules, key, HASH_FIND, NULL);
		FwSeen	   *seen = hash_search(fw_seen, key, HASH_FIND, NULL);

		if (rule)
			rule->has_tree = true;
		if (seen)
			seen->has_tree = true;
		for (int c = 0; c < TREE_PIECES(trees[i].len); c++)
		{
			TreeKey		chunk;

			tree_key(&chunk, key, c);
			if (hash_search(fw_trees, &chunk, HASH_REMOVE, NULL))
				fw->tree_chunks--;
		}
	}
	LWLockRelease(fw->lock);
}

/* ---------------- counts per check ---------------- */

static void
count_key(FwCountKey *key, const char *dbname, const char *rolename,
		  uint32 check)
{
	memset(key, 0, sizeof(*key));
	strlcpy(NameStr(key->dbname), dbname, NAMEDATALEN);
	strlcpy(NameStr(key->rolename), rolename, NAMEDATALEN);
	key->check = check;
}

/* The caller holds the lock exclusively. */
static void
add_count(FwCountKey *key)
{
	CountEntry *entry;
	bool		found;

	ASSERT_EXCLUSIVE();
	if (hash_search(fw_counts, key, HASH_FIND, NULL) == NULL &&
		hash_get_num_entries(fw_counts) >= FW_MAX_COUNTS)
	{
		memset(&key->dbname, 0, sizeof(key->dbname));
		memset(&key->rolename, 0, sizeof(key->rolename));
	}
	entry = hash_search(fw_counts, key, HASH_ENTER, &found);
	if (!found)
		pg_atomic_init_u64(&entry->count, 0);
	pg_atomic_fetch_add_u64(&entry->count, 1);
}

/* Count a statement without a rule, as check 0, and each check in checks. */
void
fw_store_count_checks(const char *dbname, const char *rolename, uint32 checks)
{
	FwCountKey	key;
	uint32		missing = 0;	/* bit i: check i has no entry yet */
	uint32		check = 0;

	count_key(&key, dbname, rolename, 0);
	LWLockAcquire(fw->lock, LW_SHARED);
	for (int i = 0; i <= FW_RISK_BITS; i++)
	{
		CountEntry *entry;

		check = i == 0 ? 0 : (uint32) 1 << (i - 1);
		if (check != 0 && !(checks & check))
			continue;
		key.check = check;
		entry = hash_search(fw_counts, &key, HASH_FIND, NULL);
		if (entry)
			pg_atomic_fetch_add_u64(&entry->count, 1);
		else
			missing |= 1 << i;
	}
	LWLockRelease(fw->lock);
	if (!missing)
		return;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	for (int i = 0; missing >> i; i++)
		if (missing & (1 << i))
		{
			count_key(&key, dbname, rolename, i == 0 ? 0 : 1 << (i - 1));
			add_count(&key);
		}
	LWLockRelease(fw->lock);
}

/* ---------------- for templates ---------------- */

/* Changes whenever a table, function or column may have become known or not. */
uint64
fw_store_objects_generation(void)
{
	return pg_atomic_read_u64(&fw->objects_generation);
}

static void
objects_changed(void)
{
	pg_atomic_fetch_add_u64(&fw->objects_generation, 1);
}

/* Changes whenever the rules may have. */
uint64
fw_store_generation(void)
{
	return pg_atomic_read_u64(&fw->generation);
}

/*
 * Copy up to limit split rules, approved or refused: those of one owner and
 * base, or with owner NULL all of them.  *refused tells whether any of them,
 * copied or not, is refused.
 */
int
fw_store_members(const FwKey *owner, const uint8 *base, FwMember *members,
				 int limit, bool *refused)
{
	HASH_SEQ_STATUS seq;
	FwEntry    *entry;
	int			n = 0;

	*refused = false;
	LWLockAcquire(fw->lock, LW_SHARED);
	hash_seq_init(&seq, fw_rules);
	while ((entry = hash_seq_search(&seq)) != NULL)
	{
		if (!is_loaded(entry->status) || !entry->split.split ||
			(owner &&
			 (memcmp(&entry->key.dbname, &owner->dbname, sizeof(NameData)) != 0 ||
			  memcmp(&entry->key.rolename, &owner->rolename,
					 sizeof(NameData)) != 0 ||
			  memcmp(entry->split.base, base, FW_DIGEST_LEN) != 0)))
			continue;
		if (entry->status == FW_REFUSED)
			*refused = true;
		if (n == limit)
			continue;
		members[n].key = entry->key;
		members[n].split = entry->split;
		members[n].day = entry->day;
		members[n].flagged = entry->checks != 0;
		members[n].refused = entry->status == FW_REFUSED;
		n++;
	}
	LWLockRelease(fw->lock);

	return n;
}

/* ---------------- for the views ---------------- */

void
fw_store_note_recent(const FwRecent *recent)
{
	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	fw->recent[fw->recorded++ % FW_MAX_RECENT] = *recent;
	LWLockRelease(fw->lock);
}

/* Copy them, newest first, to recent[FW_MAX_RECENT]; returns how many. */
int
fw_store_recent(FwRecent *recent)
{
	int			n;

	LWLockAcquire(fw->lock, LW_SHARED);
	n = (int) Min(fw->recorded, FW_MAX_RECENT);
	for (int i = 0; i < n; i++)
		recent[i] = fw->recent[(fw->recorded - 1 - i) % FW_MAX_RECENT];
	LWLockRelease(fw->lock);

	return n;
}

void
fw_store_stats(FwStats *stats)
{
	stats->synced = (TimestampTz) pg_atomic_read_u64(&fw->synced);
	LWLockAcquire(fw->lock, LW_SHARED);
	stats->approved = fw->count[FW_APPROVED];
	stats->refused = fw->count[FW_REFUSED];
	stats->unsaved = fw->unsaved;
	stats->noted = fw->seen;
	stats->objects = fw->objects;
	stats->columns = fw->columns;
	LWLockRelease(fw->lock);
}

/* The callback runs with the lock held. */
void
fw_store_foreach_count(void (*callback) (const FwCountKey *key, uint64 count,
										 void *arg),
					   void *arg)
{
	HASH_SEQ_STATUS seq;
	CountEntry *entry;

	LWLockAcquire(fw->lock, LW_SHARED);
	hash_seq_init(&seq, fw_counts);
	while ((entry = hash_seq_search(&seq)) != NULL)
		callback(&entry->key, pg_atomic_read_u64(&entry->count), arg);
	LWLockRelease(fw->lock);
}

/* The callback runs with the lock held. */
void
fw_store_foreach(void (*callback) (const FwKey *key, FwStatus status,
								   const char *query, int encoding,
								   uint64 calls, void *arg),
				 void *arg)
{
	HASH_SEQ_STATUS seq;
	FwEntry    *entry;
	FwSeen	   *seen;

	LWLockAcquire(fw->lock, LW_SHARED);
	hash_seq_init(&seq, fw_rules);
	while ((entry = hash_seq_search(&seq)) != NULL)
		callback(&entry->key, entry->status, entry->query, entry->encoding,
				 pg_atomic_read_u64(&entry->calls), arg);
	hash_seq_init(&seq, fw_seen);
	while ((seen = hash_seq_search(&seq)) != NULL)
		callback(&seen->key, seen->status, seen->data, seen->encoding,
				 pg_atomic_read_u64(&seen->calls), arg);
	LWLockRelease(fw->lock);
}

/* At most once a minute, so that the log isn't flooded. */
static bool
warning_due(pg_atomic_uint64 *warned)
{
	uint64		last = pg_atomic_read_u64(warned);
	TimestampTz now = GetCurrentTimestamp();

	if (last != 0 &&
		!TimestampDifferenceExceeds((TimestampTz) last, now, 60 * 1000))
		return false;
	/* of those that get here together, one wins */
	return pg_atomic_compare_exchange_u64(warned, &last,
										  (uint64) now);
}

bool
fw_store_full_warning_due(void)
{
	return warning_due(&fw->full_warned);
}

bool
fw_store_module_warning_due(void)
{
	return warning_due(&fw->module_warned);
}

void
fw_count_warning(void)
{
	pg_atomic_fetch_add_u64(&fw->warnings, 1);
}

void
fw_count_error(void)
{
	pg_atomic_fetch_add_u64(&fw->errors, 1);
}

uint64
fw_warning_count(void)
{
	return pg_atomic_read_u64(&fw->warnings);
}

uint64
fw_error_count(void)
{
	return pg_atomic_read_u64(&fw->errors);
}

void
fw_reset_counts(void)
{
	HASH_SEQ_STATUS seq;
	CountEntry *entry;

	pg_atomic_write_u64(&fw->warnings, 0);
	pg_atomic_write_u64(&fw->errors, 0);

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	hash_seq_init(&seq, fw_counts);
	while ((entry = hash_seq_search(&seq)) != NULL)
		hash_search(fw_counts, &entry->key, HASH_REMOVE, NULL);
	LWLockRelease(fw->lock);
}
