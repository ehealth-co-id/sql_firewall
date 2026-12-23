/*-------------------------------------------------------------------------
 *
 * store.c
 *		Rules in shared memory.
 *
 * Lookups read only this.  Approved rules are a copy of the table, loaded by
 * the worker in worker.c.  Learned rules wait here to be saved to it, and
 * pending rules (statements that were rejected) exist here only.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "mb/pg_wchar.h"
#include "miscadmin.h"
#include "storage/ipc.h"
#include "storage/lwlock.h"
#include "storage/shmem.h"
#include "utils/hsearch.h"
#include "utils/timestamp.h"

#include "sql_firewall.h"

typedef struct FwShared
{
	LWLock	   *lock;			/* protects the hash table and the counts */
	int			count[3];		/* entries of each FwStatus */
	int			unsaved;		/* learned entries not yet inserted */
	int			objects;		/* entries of fw_objects */
	int			unsaved_objects;
	pg_atomic_uint64 synced;	/* when the rules were last current; 0 never */
	pg_atomic_uint64 full_warned;	/* last warning that the rules are full */
	pg_atomic_uint64 warnings;
	pg_atomic_uint64 errors;
} FwShared;

static FwShared *fw = NULL;
static HTAB *fw_rules = NULL;
static HTAB *fw_objects = NULL;

typedef struct ObjectEntry
{
	FwObjectKey key;			/* must be first */
	bool		approved;		/* in the table */
	bool		saved;			/* learned, and already inserted */
	bool		seen;			/* used by fw_store_load_objects() */
	char		name[FW_OBJECT_NAME_LEN];
} ObjectEntry;

static Size
entry_size(void)
{
	return MAXALIGN(offsetof(FwEntry, query) + fw_query_size);
}

static long
table_size(void)
{
	return (long) fw_max_rules + FW_MAX_PENDING;
}

void
fw_store_shmem_request(void)
{
	RequestAddinShmemSpace(add_size(MAXALIGN(sizeof(FwShared)),
									hash_estimate_size(table_size(),
													   entry_size())));
	RequestAddinShmemSpace(hash_estimate_size(FW_MAX_OBJECTS,
											  sizeof(ObjectEntry)));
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
		pg_atomic_init_u64(&fw->warnings, 0);
		pg_atomic_init_u64(&fw->errors, 0);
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

/* ---------------- entries; the caller holds the lock exclusively ---------------- */

static void
set_text(FwEntry *entry, const char *query, int len, int encoding)
{
	entry->encoding = encoding;
	len = pg_encoding_mbcliplen(encoding, query, len, fw_query_size - 1);
	memcpy(entry->query, query, len);
	entry->query[len] = '\0';
}

static void
set_status(FwEntry *entry, FwStatus status)
{
	if (entry->status == FW_LEARNED && !entry->saved)
		fw->unsaved--;
	fw->count[entry->status]--;
	entry->status = status;
	entry->saved = false;
	fw->count[status]++;
	if (status == FW_LEARNED)
		fw->unsaved++;
}

static FwEntry *
new_entry(const FwKey *key, FwStatus status, const char *query, int len,
		  int encoding)
{
	bool		found;
	FwEntry    *entry = hash_search(fw_rules, key, HASH_ENTER, &found);

	Assert(!found);
	entry->status = FW_PENDING;
	entry->saved = false;
	entry->seen = false;
	pg_atomic_init_u64(&entry->calls, 0);
	fw->count[FW_PENDING]++;
	set_status(entry, status);
	set_text(entry, query, len, encoding);
	return entry;
}

static void
remove_entry(FwEntry *entry)
{
	set_status(entry, FW_PENDING);
	fw->count[FW_PENDING]--;
	hash_search(fw_rules, &entry->key, HASH_REMOVE, NULL);
}

/* Room for one more approved or learned rule? */
static bool
is_full(void)
{
	return fw->count[FW_APPROVED] + fw->count[FW_LEARNED] >= fw_max_rules;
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
		pg_atomic_fetch_add_u64(&entry->calls, 1);
	}
	LWLockRelease(fw->lock);

	return result;
}

/* Copy the text of a rule of any status. */
bool
fw_store_find(const FwKey *key, char **query, int *encoding)
{
	FwEntry    *entry;

	LWLockAcquire(fw->lock, LW_SHARED);
	entry = hash_search(fw_rules, key, HASH_FIND, NULL);
	if (entry)
	{
		*query = pstrdup(entry->query);
		*encoding = entry->encoding;
	}
	LWLockRelease(fw->lock);

	return entry != NULL;
}

/* Is there room to approve this rule? */
bool
fw_store_has_room(const FwKey *key)
{
	FwEntry    *entry;
	bool		room;

	LWLockAcquire(fw->lock, LW_SHARED);
	entry = hash_search(fw_rules, key, HASH_FIND, NULL);
	room = (entry && entry->status != FW_PENDING) || !is_full();
	LWLockRelease(fw->lock);

	return room;
}

/*
 * Queue a rule for saving.  Returns false if there is no room.  A rule learned
 * again before it has been loaded is saved again, in case its row is gone.
 */
bool
fw_store_learn(const FwKey *key, const char *query, int encoding)
{
	FwEntry    *entry;
	bool		room = true;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	entry = hash_search(fw_rules, key, HASH_FIND, NULL);
	if (entry && entry->status == FW_APPROVED)
		;
	else if (entry && entry->status == FW_LEARNED)
		set_status(entry, FW_LEARNED);
	else if (is_full())
		room = false;
	else if (entry)
		set_status(entry, FW_LEARNED);
	else
		new_entry(key, FW_LEARNED, query, strlen(query), encoding);
	LWLockRelease(fw->lock);

	return room;
}

/* Remember a rejected statement, if there is room. */
void
fw_store_add_pending(const FwKey *key, const char *query, int encoding)
{
	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	if (fw->count[FW_PENDING] < FW_MAX_PENDING &&
		hash_search(fw_rules, key, HASH_FIND, NULL) == NULL)
		pg_atomic_write_u64(&new_entry(key, FW_PENDING, query, strlen(query),
									   encoding)->calls, 1);
	LWLockRelease(fw->lock);
}

/*
 * Forget a pending or learned rule, or with key NULL all of them.  Approved
 * rules are removed only by loading.  Returns true if anything was forgotten.
 */
bool
fw_store_forget(const FwKey *key)
{
	HASH_SEQ_STATUS seq;
	FwEntry    *entry;
	bool		forgot = false;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	hash_seq_init(&seq, fw_rules);
	while ((entry = hash_seq_search(&seq)) != NULL)
		if (entry->status != FW_APPROVED &&
			(!key || memcmp(key, &entry->key, sizeof(FwKey)) == 0))
		{
			remove_entry(entry);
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
	result = fw->unsaved > 0 || fw->unsaved_objects > 0;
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
 * Make the approved rules those of the table.  Call counts, pending and learned
 * rules are kept.  Returns the number of rules that did not fit.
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
		if (entry->status == FW_APPROVED && !entry->seen)
			remove_entry(entry);

	for (uint64 i = 0; i < count; i++)
	{
		const FwRule *rule = &rules[i];

		entry = hash_search(fw_rules, &rule->key, HASH_FIND, NULL);
		if ((!entry || entry->status == FW_PENDING) && is_full())
		{
			dropped++;
			continue;
		}
		if (!entry)
			new_entry(&rule->key, FW_APPROVED, rule->query, rule->query_len,
					  rule->encoding);
		else
		{
			set_status(entry, FW_APPROVED);
			set_text(entry, rule->query, rule->query_len, rule->encoding);
		}
	}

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
	fw_sha256(name, strlen(name), key->digest);
}

/* The caller holds the lock exclusively; NULL if there is no room. */
static ObjectEntry *
new_object(const FwObjectKey *key, const char *name)
{
	ObjectEntry *entry;

	if (fw->objects >= FW_MAX_OBJECTS)
		return NULL;
	entry = hash_search(fw_objects, key, HASH_ENTER, NULL);
	entry->approved = entry->saved = entry->seen = false;
	strlcpy(entry->name, name, sizeof(entry->name));
	fw->objects++;
	return entry;
}

/* Queue an object for saving.  Returns false if there is no room. */
bool
fw_store_learn_object(const FwObjectKey *key, const char *name)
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
		if (new_object(key, name))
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
		strlcpy(objects[n].name, entry->name, sizeof(objects[n].name));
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

static void
remove_object(ObjectEntry *entry)
{
	if (!entry->approved && !entry->saved)
		fw->unsaved_objects--;
	fw->objects--;
	hash_search(fw_objects, &entry->key, HASH_REMOVE, NULL);
}

/* Make the known objects those of the table, keeping unsaved ones. */
void
fw_store_load_objects(const FwObject *objects, uint64 count)
{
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
			entry = new_object(&objects[i].key, objects[i].name);
		if (!entry)
			continue;
		if (!entry->approved && !entry->saved)
			fw->unsaved_objects--;
		entry->approved = true;
	}
	LWLockRelease(fw->lock);
}

/* Forget the objects that are not in the table. */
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
	LWLockRelease(fw->lock);
}

/* The approved rules are current as of now. */
void
fw_store_synced(void)
{
	pg_atomic_write_u64(&fw->synced, (uint64) GetCurrentTimestamp());
}

/* The callback runs with the lock held. */
void
fw_store_foreach(void (*callback) (FwEntry *entry, void *arg), void *arg)
{
	HASH_SEQ_STATUS seq;
	FwEntry    *entry;

	LWLockAcquire(fw->lock, LW_SHARED);
	hash_seq_init(&seq, fw_rules);
	while ((entry = hash_seq_search(&seq)) != NULL)
		callback(entry, arg);
	LWLockRelease(fw->lock);
}

/*
 * Is it time to report again that the rules are full?  Once a minute for the
 * whole server: otherwise every new statement would add to the log.
 */
bool
fw_store_full_warning_due(void)
{
	uint64		last = pg_atomic_read_u64(&fw->full_warned);
	TimestampTz now = GetCurrentTimestamp();

	if (last != 0 &&
		!TimestampDifferenceExceeds((TimestampTz) last, now, 60 * 1000))
		return false;
	/* of those that get here together, one wins */
	return pg_atomic_compare_exchange_u64(&fw->full_warned, &last,
										  (uint64) now);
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
	pg_atomic_write_u64(&fw->warnings, 0);
	pg_atomic_write_u64(&fw->errors, 0);
}
