/*
 * libFuzzer harness for format.c, which parses bytes read from the rule file
 * and from WAL.  Each input is tried as is, and again with a correct checksum,
 * so that the fuzzer gets past it.
 */
#include "postgres.h"

#include "port/pg_crc32c.h"

#include "sql_firewall.h"

/* format.c only appends; the rest of StringInfo isn't needed */
void
appendBinaryStringInfo(StringInfo str, const void *data, int datalen)
{
	str->data = realloc(str->data, str->len + datalen + 1);
	memcpy(str->data + str->len, data, datalen);
	str->len += datalen;
}

static void
parse(const char *data, int len)
{
	FwReader	r;
	FwRecord	record;

	if (fw_format_problem(data, len) != NULL)
		return;
	/* whatever passes the check must be readable, within the data */
	if (fw_format_open(&r, data, len) != NULL)
		abort();
	for (uint32 i = 0; i < r.count; i++)
	{
		volatile char sink = 0;

		if (!fw_format_next(&r, &record))
			abort();
		for (int j = 0; j < record.query_len; j++)
			sink ^= record.query[j];
		if (record.key.dbname.data[NAMEDATALEN - 1] != '\0' ||
			record.key.rolename.data[NAMEDATALEN - 1] != '\0')
			abort();
	}
}

int
LLVMFuzzerTestOneInput(const uint8 *input, size_t size)
{
	char	   *copy;
	pg_crc32c	crc;

	if (size > 1 << 20)
		return 0;
	copy = malloc(size ? size : 1);		/* exact size, to catch overreads */
	memcpy(copy, input, size);
	parse(copy, size);
	if (size >= sizeof(crc))
	{
		INIT_CRC32C(crc);
		COMP_CRC32C(crc, copy, size - sizeof(crc));
		FIN_CRC32C(crc);
#ifndef WORDS_BIGENDIAN
		crc = __builtin_bswap32(crc);
#endif
		memcpy(copy + size - sizeof(crc), &crc, sizeof(crc));
		parse(copy, size);
	}
	free(copy);
	return 0;
}
