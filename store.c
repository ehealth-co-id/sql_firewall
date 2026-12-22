/*-------------------------------------------------------------------------
 *
 * store.c
 *		Rules in shared memory, and their file on disk.
 *
 * Adding or removing rules needs the lock exclusively.  Lookups need it
 * shared; counters are atomics.
 *
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <unistd.h>

#include "mb/pg_wchar.h"
#include "miscadmin.h"
#include "pgstat.h"
#include "storage/fd.h"
#include "storage/ipc.h"
#include "storage/lwlock.h"
#include "storage/shmem.h"
#include "utils/hsearch.h"

#include "sql_firewall.h"

#define FW_FILE			PGSTAT_STAT_PERMANENT_DIRECTORY "/sql_firewall.stat"
#define FW_TEMP_FILE	FW_FILE ".tmp"
#define FW_FILE_MAGIC	0x46570002

typedef struct FwShared
{
	LWLock	   *lock;
	pg_atomic_uint64 warnings;
	pg_atomic_uint64 errors;
} FwShared;

typedef struct FwFileHeader
{
	uint32		magic;
	uint32		pg_major;		/* query trees change between major versions */
	uint64		warnings;
	uint64		errors;
	uint32		count;
} FwFileHeader;

typedef struct FwFileRecord
{
	FwKey		key;
	uint64		calls;
	int32		encoding;
	int32		query_len;		/* bytes of text that follow */
} FwFileRecord;

static FwShared *fw = NULL;
static HTAB *fw_rules = NULL;

static Size
entry_size(void)
{
	return MAXALIGN(offsetof(FwEntry, query) + fw_query_size);
}

void
fw_store_shmem_request(void)
{
	RequestAddinShmemSpace(add_size(MAXALIGN(sizeof(FwShared)),
									hash_estimate_size(fw_max_rules,
													   entry_size())));
	RequestNamedLWLockTranche("sql_firewall", 1);
}

/* Insert or find a rule.  Caller holds the lock exclusively. */
static bool
insert_rule(const FwKey *key, const char *query, int encoding, uint64 calls)
{
	FwEntry    *entry;
	bool		found;
	int			len;

	entry = hash_search(fw_rules, key, HASH_FIND, NULL);
	if (entry)
	{
		pg_atomic_fetch_add_u64(&entry->calls, calls);
		return true;
	}

	if (hash_get_num_entries(fw_rules) >= fw_max_rules)
		return false;

	entry = hash_search(fw_rules, key, HASH_ENTER, &found);
	pg_atomic_init_u64(&entry->calls, calls);
	entry->encoding = encoding;
	len = pg_encoding_mbcliplen(encoding, query, strlen(query),
								fw_query_size - 1);
	memcpy(entry->query, query, len);
	entry->query[len] = '\0';

	return true;
}

/*
 * Load the saved rules.  On any problem the remaining rules are dropped, which
 * makes enforcing mode stricter rather than looser.
 */
static void
load_rules(void)
{
	FILE	   *file;
	FwFileHeader header;
	uint32		i;

	file = AllocateFile(FW_FILE, PG_BINARY_R);
	if (file == NULL)
	{
		if (errno != ENOENT)
			ereport(LOG,
					(errcode_for_file_access(),
					 errmsg("could not read sql_firewall file \"%s\": %m",
							FW_FILE)));
		return;
	}

	if (fread(&header, sizeof(header), 1, file) != 1 ||
		header.magic != FW_FILE_MAGIC ||
		header.pg_major != PG_VERSION_NUM / 10000)
		goto invalid;

	pg_atomic_write_u64(&fw->warnings, header.warnings);
	pg_atomic_write_u64(&fw->errors, header.errors);

	for (i = 0; i < header.count; i++)
	{
		FwFileRecord record;
		char	   *query;

		if (fread(&record, sizeof(record), 1, file) != 1 ||
			record.query_len < 0 || record.query_len >= 1024 * 1024 ||
			!PG_VALID_BE_ENCODING(record.encoding))
			goto invalid;

		query = palloc(record.query_len + 1);
		if (fread(query, 1, record.query_len, file) != record.query_len)
			goto invalid;
		query[record.query_len] = '\0';

		if (!insert_rule(&record.key, query, record.encoding, record.calls))
		{
			ereport(LOG,
					(errmsg("sql_firewall.max is too low to load all saved rules")));
			break;
		}
		pfree(query);
	}

	FreeFile(file);
	return;

invalid:
	ereport(LOG,
			(errmsg("ignoring invalid data in sql_firewall file \"%s\"",
					FW_FILE)));
	FreeFile(file);
}

/* Write all rules.  Caller holds the lock, or is the only process. */
static void
write_rules(void)
{
	FILE	   *file;
	FwFileHeader header;
	HASH_SEQ_STATUS seq;
	FwEntry    *entry;

	file = AllocateFile(FW_TEMP_FILE, PG_BINARY_W);
	if (file == NULL)
		goto error;

	memset(&header, 0, sizeof(header));
	header.magic = FW_FILE_MAGIC;
	header.pg_major = PG_VERSION_NUM / 10000;
	header.warnings = pg_atomic_read_u64(&fw->warnings);
	header.errors = pg_atomic_read_u64(&fw->errors);
	header.count = hash_get_num_entries(fw_rules);
	if (fwrite(&header, sizeof(header), 1, file) != 1)
		goto error;

	hash_seq_init(&seq, fw_rules);
	while ((entry = hash_seq_search(&seq)) != NULL)
	{
		FwFileRecord record;

		memset(&record, 0, sizeof(record));
		record.key = entry->key;
		record.calls = pg_atomic_read_u64(&entry->calls);
		record.encoding = entry->encoding;
		record.query_len = strlen(entry->query);

		if (fwrite(&record, sizeof(record), 1, file) != 1 ||
			fwrite(entry->query, 1, record.query_len, file) != record.query_len)
		{
			hash_seq_term(&seq);
			goto error;
		}
	}

	if (FreeFile(file))
	{
		file = NULL;
		goto error;
	}

	(void) durable_rename(FW_TEMP_FILE, FW_FILE, LOG);
	return;

error:
	ereport(LOG,
			(errcode_for_file_access(),
			 errmsg("could not write sql_firewall file \"%s\": %m",
					FW_TEMP_FILE)));
	if (file)
		FreeFile(file);
	unlink(FW_TEMP_FILE);
}

static void
save_at_shutdown(int code, Datum arg)
{
	/* Don't write after a crash. */
	if (code == 0 && fw && fw_rules)
		write_rules();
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
		fw->lock = &(GetNamedLWLockTranche("sql_firewall"))->lock;
		pg_atomic_init_u64(&fw->warnings, 0);
		pg_atomic_init_u64(&fw->errors, 0);
	}
	fw_rules = ShmemInitHash("sql_firewall rules", fw_max_rules,
#if PG_VERSION_NUM < 190000
							 fw_max_rules,	/* initial size */
#endif
							 &info, HASH_ELEM | HASH_BLOBS);

	LWLockRelease(AddinShmemInitLock);

	if (!IsUnderPostmaster)
		on_shmem_exit(save_at_shutdown, (Datum) 0);

	if (!found)
		load_rules();
}

void
fw_require_loaded(void)
{
	if (!fw || !fw_rules)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("sql_firewall must be loaded via shared_preload_libraries")));
}

/* Count a call if a rule exists. */
bool
fw_store_touch(const FwKey *key)
{
	FwEntry    *entry;

	LWLockAcquire(fw->lock, LW_SHARED);
	entry = hash_search(fw_rules, key, HASH_FIND, NULL);
	if (entry)
		pg_atomic_fetch_add_u64(&entry->calls, 1);
	LWLockRelease(fw->lock);

	return entry != NULL;
}

/* Returns false if the table is full. */
bool
fw_store_add(const FwKey *key, const char *query, int encoding, uint64 calls)
{
	bool		added;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	added = insert_rule(key, query, encoding, calls);
	LWLockRelease(fw->lock);

	return added;
}

void
fw_store_reset(void)
{
	HASH_SEQ_STATUS seq;
	FwEntry    *entry;

	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	hash_seq_init(&seq, fw_rules);
	while ((entry = hash_seq_search(&seq)) != NULL)
		hash_search(fw_rules, &entry->key, HASH_REMOVE, NULL);
	write_rules();
	LWLockRelease(fw->lock);
}

void
fw_store_save(void)
{
	/* Exclusive, so that two sessions don't write the temporary file. */
	LWLockAcquire(fw->lock, LW_EXCLUSIVE);
	write_rules();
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
