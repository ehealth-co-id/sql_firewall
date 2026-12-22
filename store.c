/*-------------------------------------------------------------------------
 *
 * store.c
 *		Rules in shared memory, and the byte format of the rule file.
 *
 * Approved rules are the same in shared memory, in the file and in the last
 * WAL record; only fw_change_rules() in wal.c and WAL replay change them.
 * Pending rules (statements that were rejected) live in shared memory only.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "mb/pg_wchar.h"
#include "miscadmin.h"
#include "storage/fd.h"
#include "storage/ipc.h"
#include "storage/lwlock.h"
#include "storage/shmem.h"
#include "utils/hsearch.h"
#include "utils/memutils.h"

#include "sql_firewall.h"

#define FW_DIR			"sql_firewall"

typedef struct FwShared
{
	LWLock	   *writer;			/* one change to approved rules at a time */
	LWLock	   *lock;			/* protects the hash table */
	int			approved;		/* number of approved rules */
	int			pending;
	pg_atomic_uint64 warnings;
	pg_atomic_uint64 errors;
} FwShared;

static FwShared *fw = NULL;
static HTAB *fw_rules = NULL;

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
	RequestNamedLWLockTranche("sql_firewall", 2);
}

static void
set_text(FwEntry *entry, const char *query, int len, int encoding)
{
	entry->encoding = encoding;
	len = pg_encoding_mbcliplen(encoding, query, len, fw_query_size - 1);
	memcpy(entry->query, query, len);
	entry->query[len] = '\0';
}

/* Find or create an entry.  Caller holds the lock exclusively. */
static FwEntry *
enter_rule(const FwKey *key, bool *found)
{
	FwEntry    *entry;

	Assert(LWLockHeldByMeInMode(fw->lock, LW_EXCLUSIVE));
	entry = hash_search(fw_rules, key, HASH_ENTER, found);
	if (!*found)
	{
		entry->approved = false;
		entry->seen = false;
		pg_atomic_init_u64(&entry->calls, 0);
		entry->encoding = PG_SQL_ASCII;
		entry->query[0] = '\0';
	}
	return entry;
}

/* ---------------- whole rule sets ---------------- */

/*
 * Write the approved rules to out, with one of them left out or one added.
 * The caller holds the writer lock.
 */
void
fw_store_serialize(StringInfo out, const FwKey *add, const char *query,
				   int encoding, const FwKey *drop, bool empty)
{
	HASH_SEQ_STATUS seq;
	FwEntry    *entry;
	uint32		count = 0;

	fw_format_begin(out);

	LWLockAcquire(fw->lock, LW_SHARED);
	if (!empty)
	{
		hash_seq_init(&seq, fw_rules);
		while ((entry = hash_seq_search(&seq)) != NULL)
		{
			if (!entry->approved ||
				(drop && memcmp(drop, &entry->key, sizeof(FwKey)) == 0) ||
				(add && memcmp(add, &entry->key, sizeof(FwKey)) == 0))
				continue;
			fw_format_rule(out, &entry->key, entry->encoding, entry->query);
			count++;
		}
	}
	LWLockRelease(fw->lock);

	if (add)
	{
		char	   *clipped = pnstrdup(query,
									   pg_encoding_mbcliplen(encoding, query,
															 strlen(query),
															 fw_query_size - 1));

		fw_format_rule(out, add, encoding, clipped);
		pfree(clipped);
		count++;
	}

	fw_format_end(out, count);
}

/*
 * Remove the approved rules that data doesn't hold.  Caller holds the lock
 * exclusively.
 */
static void
remove_stale(const char *data, int len)
{
	FwReader	r;
	FwRecord	record;
	HASH_SEQ_STATUS seq;
	FwEntry    *entry;

	Assert(LWLockHeldByMeInMode(fw->lock, LW_EXCLUSIVE));
	hash_seq_init(&seq, fw_rules);
	while ((entry = hash_seq_search(&seq)) != NULL)
		entry->seen = false;

	(void) fw_format_open(&r, data, len);
	for (uint32 i = 0; i < r.count && fw_format_next(&r, &record); i++)
	{
		entry = hash_search(fw_rules, &record.key, HASH_FIND, NULL);
		if (entry)
			entry->seen = true;
	}

	hash_seq_init(&seq, fw_rules);
	while ((entry = hash_seq_search(&seq)) != NULL)
		if (entry->approved && !entry->seen)
		{
			fw->approved--;
			hash_search(fw_rules, &entry->key, HASH_REMOVE, NULL);
		}
}

/* Approve one rule.  Returns false if there is no room for it. */
static bool
approve_record(const FwRecord *record)
{
	bool		found;
	FwEntry    *entry;

	Assert(LWLockHeldByMeInMode(fw->lock, LW_EXCLUSIVE));
	entry = hash_search(fw_rules, &record->key, HASH_FIND, NULL);
	if ((!entry || !entry->approved) && fw->approved >= fw_max_rules)
		return false;
	entry = enter_rule(&record->key, &found);
	if (!entry->approved)
	{
		if (found)
			fw->pending--;
		entry->approved = true;
		fw->approved++;
	}
	set_text(entry, record->query, record->query_len, record->encoding);
	return true;
}

/*
 * Make shared memory's approved rules those in data, which has passed
 * fw_format_problem().  Call counts and pending rules are kept.
 */
void
fw_store_apply(const char *data, int len)
{
	FwReader	r;
	FwRecord	record;
	uint32		dropped = 0;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);

	/* first, to make room */
	remove_stale(data, len);

	(void) fw_format_open(&r, data, len);
	for (uint32 i = 0; i < r.count && fw_format_next(&r, &record); i++)
		if (!approve_record(&record))
			dropped++;

	LWLockRelease(fw->lock);

	if (dropped > 0)
		ereport(LOG,
				(errmsg("sql_firewall could not load %u of %u rules", dropped,
						r.count),
				 errdetail("sql_firewall.max is %d.", fw_max_rules),
				 errhint("Raise sql_firewall.max and restart; until then the statements are not allowed.")));
}

/*
 * Forget all approved rules, and keep the file aside so that a restart does
 * not bring them back.  For replay: it raises no errors.
 */
void
fw_store_discard(void)
{
	StringInfoData empty;

	initStringInfo(&empty);
	fw_format_begin(&empty);
	fw_format_end(&empty, 0);
	fw_store_apply(empty.data, empty.len);
	pfree(empty.data);

	if (access(FW_FILE, F_OK) == 0)
		(void) durable_rename(FW_FILE, FW_FILE ".bad", LOG);
}

/* ---------------- files ---------------- */

/* Write and fsync a file.  On failure report at elevel and return false. */
bool
fw_file_write(const char *path, const char *data, int len, int elevel)
{
	int			fd;

	if (MakePGDirectory(FW_DIR) == 0)
		fsync_fname(".", true);
	else if (errno != EEXIST)
	{
		ereport(elevel,
				(errcode_for_file_access(),
				 errmsg("sql_firewall could not create directory \"%s\": %m",
						FW_DIR)));
		return false;
	}

	fd = OpenTransientFile(path, O_WRONLY | O_CREAT | O_TRUNC | PG_BINARY);
	if (fd < 0)
	{
		ereport(elevel,
				(errcode_for_file_access(),
				 errmsg("sql_firewall could not create file \"%s\": %m", path)));
		return false;
	}
	errno = 0;
	if (write(fd, data, len) != len)
	{
		int			saved = errno ? errno : ENOSPC;

		CloseTransientFile(fd);
		errno = saved;
		ereport(elevel,
				(errcode_for_file_access(),
				 errmsg("sql_firewall could not write %d bytes to file \"%s\": %m",
						len, path)));
		return false;
	}
	if (pg_fsync(fd) != 0 || CloseTransientFile(fd) != 0)
	{
		ereport(elevel,
				(errcode_for_file_access(),
				 errmsg("sql_firewall could not flush file \"%s\": %m", path)));
		return false;
	}
	return true;
}

/*
 * Load the rule file at startup.  A file that can't be used is set aside, so
 * that the next change doesn't destroy it, and no rules are loaded.
 */
static void
load_rules(void)
{
	FILE	   *file;
	struct stat st;
	char	   *data;
	const char *problem;

	file = AllocateFile(FW_FILE, PG_BINARY_R);
	if (file == NULL)
	{
		if (errno != ENOENT)
			ereport(LOG,
					(errcode_for_file_access(),
					 errmsg("sql_firewall could not open rule file \"%s\": %m",
							FW_FILE),
					 errdetail("No rules are loaded.")));
		return;
	}

	if (fstat(fileno(file), &st) != 0)
	{
		problem = psprintf("cannot stat it: %m");
		data = NULL;
	}
	else if (st.st_size > (off_t) (MaxAllocSize / 2))
	{
		problem = psprintf("it is too large: %lld bytes", (long long) st.st_size);
		data = NULL;
	}
	else
	{
		data = palloc(st.st_size + 1);
		if (fread(data, 1, st.st_size, file) != st.st_size)
			problem = psprintf("could not read %lld bytes: %m",
							   (long long) st.st_size);
		else
			problem = fw_format_problem(data, st.st_size);
	}
	FreeFile(file);

	if (problem)
	{
		ereport(LOG,
				(errmsg("sql_firewall cannot use rule file \"%s\": %s", FW_FILE,
						problem),
				 errdetail("No rules are loaded. The file is renamed to \"%s\".",
						   FW_FILE ".bad"),
				 errhint("Learn or approve the rules again, or restore a good copy of the file and restart.")));
		(void) durable_rename(FW_FILE, FW_FILE ".bad", LOG);
	}
	else
		fw_store_apply(data, st.st_size);

	if (data)
		pfree(data);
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
		LWLockPadded *locks = GetNamedLWLockTranche("sql_firewall");

		fw->writer = &locks[0].lock;
		fw->lock = &locks[1].lock;
		fw->approved = 0;
		fw->pending = 0;
		pg_atomic_init_u64(&fw->warnings, 0);
		pg_atomic_init_u64(&fw->errors, 0);
	}
	fw_rules = ShmemInitHash("sql_firewall rules", table_size(),
#if PG_VERSION_NUM < 190000
							 table_size(),	/* initial size */
#endif
							 &info, HASH_ELEM | HASH_BLOBS);

	LWLockRelease(AddinShmemInitLock);

	if (!found)
		load_rules();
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

/* ---------------- lookups and pending rules ---------------- */

LWLock *
fw_store_writer_lock(void)
{
	return fw->writer;
}

/* Is there an approved rule?  Counts the call. */
bool
fw_store_allows(const FwKey *key)
{
	FwEntry    *entry;
	bool		approved = false;

	LWLockAcquire(fw->lock, LW_SHARED);
	entry = hash_search(fw_rules, key, HASH_FIND, NULL);
	if (entry)
	{
		approved = entry->approved;
		pg_atomic_fetch_add_u64(&entry->calls, 1);
	}
	LWLockRelease(fw->lock);

	return approved;
}

/*
 * Look up a rule of either status.  If query isn't NULL, it receives a copy of
 * the text, and *encoding its encoding.
 */
bool
fw_store_find(const FwKey *key, bool *approved, char **query, int *encoding)
{
	FwEntry    *entry;

	LWLockAcquire(fw->lock, LW_SHARED);
	entry = hash_search(fw_rules, key, HASH_FIND, NULL);
	if (entry)
	{
		*approved = entry->approved;
		if (query)
		{
			*query = pstrdup(entry->query);
			*encoding = entry->encoding;
		}
	}
	LWLockRelease(fw->lock);

	return entry != NULL;
}

/* Is there room for one more approved rule? */
bool
fw_store_has_room(void)
{
	bool		room;

	LWLockAcquire(fw->lock, LW_SHARED);
	room = fw->approved < fw_max_rules;
	LWLockRelease(fw->lock);

	return room;
}

/* Remember a rejected statement, if there is room. */
void
fw_store_add_pending(const FwKey *key, const char *query, int encoding)
{
	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	if (fw->pending < FW_MAX_PENDING &&
		hash_search(fw_rules, key, HASH_FIND, NULL) == NULL)
	{
		bool		found;
		FwEntry    *entry = enter_rule(key, &found);

		set_text(entry, query, strlen(query), encoding);
		pg_atomic_write_u64(&entry->calls, 1);
		fw->pending++;
	}
	LWLockRelease(fw->lock);
}

/* Forget a pending rule, or with key NULL all of them. */
void
fw_store_remove_pending(const FwKey *key)
{
	HASH_SEQ_STATUS seq;
	FwEntry    *entry;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	hash_seq_init(&seq, fw_rules);
	while ((entry = hash_seq_search(&seq)) != NULL)
		if (!entry->approved &&
			(!key || memcmp(key, &entry->key, sizeof(FwKey)) == 0))
		{
			fw->pending--;
			hash_search(fw_rules, &entry->key, HASH_REMOVE, NULL);
		}
	LWLockRelease(fw->lock);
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
