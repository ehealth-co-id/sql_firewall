/*-------------------------------------------------------------------------
 *
 * format.c
 *		The bytes of a rule set, as written to the rule file and to WAL.
 *
 *		magic, format version, fingerprint version, PostgreSQL major,
 *		rule count, the rules, CRC-32C
 *
 * Integers are in network byte order and strings carry their length.  Nothing
 * here touches shared memory or files.
 *
 * To add a field: append it to the header or the rule, raise
 * FW_FORMAT_VERSION, and read it only if reader->version is that high, with a
 * default otherwise.  A reader refuses versions newer than its own.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "mb/pg_wchar.h"
#include "port/pg_bswap.h"
#include "port/pg_crc32c.h"

#include "sql_firewall.h"

#define FW_MAGIC			0x46575253	/* "FWRS" */
#define FW_FORMAT_VERSION	1
#define COUNT_OFFSET		(4 * sizeof(uint32))

static void
put_u32(StringInfo out, uint32 value)
{
	value = pg_hton32(value);
	appendBinaryStringInfo(out, (const char *) &value, sizeof(value));
}

static void
put_bytes(StringInfo out, const char *data, int len)
{
	put_u32(out, len);
	appendBinaryStringInfo(out, data, len);
}

/* Reading past the end sets bad instead of raising an error: redo calls this. */
static const char *
get_raw(FwReader *r, uint32 len)
{
	const char *result = r->pos;

	if (r->bad || len > (uint32) r->left)
	{
		r->bad = true;
		return NULL;
	}
	r->pos += len;
	r->left -= len;
	return result;
}

static uint32
get_u32(FwReader *r)
{
	const char *data = get_raw(r, sizeof(uint32));
	uint32		value = 0;

	if (data)
		memcpy(&value, data, sizeof(value));
	return pg_ntoh32(value);
}

static bool
get_name(FwReader *r, NameData *name)
{
	uint32		len = get_u32(r);
	const char *data = get_raw(r, len);

	if (!data || len >= NAMEDATALEN)
		return false;
	memcpy(NameStr(*name), data, len);
	return true;
}

/* Start a rule set in the empty buffer out. */
void
fw_format_begin(StringInfo out)
{
	Assert(out->len == 0);
	put_u32(out, FW_MAGIC);
	put_u32(out, FW_FORMAT_VERSION);
	put_u32(out, FW_ENCODING_VERSION);
	put_u32(out, PG_VERSION_NUM / 10000);
	put_u32(out, 0);			/* count, set by fw_format_end */
}

void
fw_format_rule(StringInfo out, const FwKey *key, int encoding,
			   const char *query)
{
	put_bytes(out, NameStr(key->dbname), strlen(NameStr(key->dbname)));
	put_bytes(out, NameStr(key->rolename), strlen(NameStr(key->rolename)));
	put_u32(out, key->kind);
	appendBinaryStringInfo(out, (const char *) key->digest, FW_DIGEST_LEN);
	put_u32(out, encoding);
	put_bytes(out, query, strlen(query));
}

/* Finish the set, which holds count rules. */
void
fw_format_end(StringInfo out, uint32 count)
{
	pg_crc32c	crc;

	count = pg_hton32(count);
	memcpy(out->data + COUNT_OFFSET, &count, sizeof(count));

	INIT_CRC32C(crc);
	COMP_CRC32C(crc, out->data, out->len);
	FIN_CRC32C(crc);
	put_u32(out, crc);
}

/*
 * Check the checksum and header, and prepare to read reader->count rules.
 * Returns why the data can't be used, or NULL.
 */
const char *
fw_format_open(FwReader *r, const char *data, int len)
{
	pg_crc32c	crc;
	uint32		stored;

	if (len < (int) (COUNT_OFFSET + 2 * sizeof(uint32)))
		return "too short";
	INIT_CRC32C(crc);
	COMP_CRC32C(crc, data, len - sizeof(pg_crc32c));
	FIN_CRC32C(crc);
	memcpy(&stored, data + len - sizeof(stored), sizeof(stored));
	if (pg_ntoh32(stored) != crc)
		return "checksum mismatch";

	r->pos = data;
	r->left = len - (int) sizeof(pg_crc32c);
	r->bad = false;
	if (get_u32(r) != FW_MAGIC)
		return "not a sql_firewall rule set";
	r->version = get_u32(r);
	if (r->version < 1 || r->version > FW_FORMAT_VERSION)
		return "written in a format this version of sql_firewall does not know";
	if (get_u32(r) != FW_ENCODING_VERSION)
		return "written with another fingerprint version";
	if (get_u32(r) != PG_VERSION_NUM / 10000)
		return "written by another PostgreSQL major version";
	r->count = get_u32(r);
	return NULL;
}

/* Read the next rule.  Returns false if it is truncated or invalid. */
bool
fw_format_next(FwReader *r, FwRecord *record)
{
	const char *digest;

	memset(&record->key, 0, sizeof(record->key));
	if (!get_name(r, &record->key.dbname) ||
		!get_name(r, &record->key.rolename))
		return false;
	record->key.kind = get_u32(r);
	digest = get_raw(r, FW_DIGEST_LEN);
	if (!digest)
		return false;
	memcpy(record->key.digest, digest, FW_DIGEST_LEN);
	record->encoding = get_u32(r);
	record->query_len = get_u32(r);
	record->query = get_raw(r, record->query_len);
	return record->query != NULL && PG_VALID_BE_ENCODING(record->encoding);
}

/* Check a whole rule set.  Returns why it can't be used, or NULL. */
const char *
fw_format_problem(const char *data, int len)
{
	FwReader	r;
	FwRecord	record;
	const char *problem = fw_format_open(&r, data, len);

	if (problem)
		return problem;
	for (uint32 i = 0; i < r.count; i++)
		if (!fw_format_next(&r, &record))
			return "truncated or invalid rule";
	return r.left == 0 ? NULL : "unexpected data after the last rule";
}
