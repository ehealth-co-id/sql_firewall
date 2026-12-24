/*
 * treestrip.c
 *		A statement's tree without its boundaries and notes: what was hashed.
 *		Reads lines of "digest tree" in hex, writes "digest stripped", or
 *		"digest DAMAGED".  Needs no server; see fwtree.h and checktrees.sh.
 *
 * Numbers are written as this machine stores them, as the encoder did.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../fwtree.h"

#define TREE_MAX_DEPTH	2000

static bool
get_varint(const uint8_t *t, size_t len, size_t *pos, uint32_t *value)
{
	*value = 0;
	for (int shift = 0; shift < 35; shift += 7)
	{
		if (*pos >= len)
			return false;
		*value |= (uint32_t) (t[*pos] & 0x7f) << shift;
		if (!(t[(*pos)++] & 0x80))
			return true;
	}
	return false;
}

static bool
opens(uint8_t op)
{
	return op == TR_NODE || op == TR_PART ||
		(op >= TR_NAME && op < TR_NAME + TR_NAMES);
}

/* Step over one token, not what it opens. */
static bool
step(const uint8_t *t, size_t len, size_t *pos)
{
	uint32_t	n;
	uint8_t		op;

	if (*pos >= len)
		return false;
	op = t[(*pos)++];
	if (op >= TR_SMALL || op == TR_NONE || op == TR_END || opens(op))
		return true;
	if (op == TR_NOTE)
		return (*pos)++ < len;
	if (op == TR_INT)
		return get_varint(t, len, pos, &n);
	if (op != TR_STR && op != TR_COLUMN)
		return false;
	if (!get_varint(t, len, pos, &n) || n > len - *pos)
		return false;
	*pos += n;
	return true;
}

typedef struct Out
{
	uint8_t    *data;
	size_t		len;
	size_t		room;
} Out;

static bool
put(Out *out, const void *data, size_t len)
{
	if (len > out->room - out->len)
		return false;
	memcpy(out->data + out->len, data, len);
	out->len += len;
	return true;
}

static bool
put_number(Out *out, int32_t value)
{
	return put(out, &value, sizeof(value));
}

static long
tree_strip(const uint8_t *t, size_t len, uint8_t *data, size_t room)
{
	Out			out = {data, 0, room};
	size_t		part[TREE_MAX_DEPTH];	/* where a PART's length goes, or -1 */
	int			depth = 0;
	size_t		pos = 0;

	while (pos < len)
	{
		size_t		at = pos;
		uint8_t		op = t[at++];
		uint32_t	n = 0;
		bool		ok = true;

		if (!step(t, len, &pos))
			return -1;
		if (op & TR_TAG)
		{
			op &= 0x7f;
			ok = put(&out, &op, 1);
		}
		else if (op & TR_SMALL)
			ok = put_number(&out, op & 0x3f);
		else if (op == TR_INT)
		{
			(void) get_varint(t, len, &at, &n);
			ok = put_number(&out, (int32_t) ((n >> 1) ^ -(n & 1)));
		}
		else if (op == TR_NONE)
			ok = put_number(&out, -1);
		else if (op == TR_STR || op == TR_COLUMN)
		{
			(void) get_varint(t, len, &at, &n);
			ok = put_number(&out, (int32_t) n) && put(&out, t + at, n);
		}
		else if (opens(op))
		{
			if (depth == TREE_MAX_DEPTH)
				return -1;
			part[depth++] = op == TR_PART ? out.len : (size_t) -1;
			if (op == TR_PART)
				ok = put_number(&out, 0);
		}
		else if (op == TR_END)
		{
			if (depth == 0)
				return -1;
			if (part[--depth] != (size_t) -1)
			{
				int32_t		size = (int32_t) (out.len - part[depth] - 4);

				memcpy(out.data + part[depth], &size, 4);
			}
		}
		if (!ok)
			return -1;
	}
	return depth == 0 ? (long) out.len : -1;
}

static int
hex(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

int
main(void)
{
	static char line[2 * FW_TREE_MAX + 200];
	static uint8_t tree[FW_TREE_MAX];
	static uint8_t plain[5 * FW_TREE_MAX];

	while (fgets(line, sizeof(line), stdin))
	{
		char	   *p = strchr(line, ' ');
		size_t		len = 0;
		long		out = -1;

		if (!p)
			return 1;
		*p++ = '\0';
		while (len < sizeof(tree) && hex(p[0]) >= 0 && hex(p[1]) >= 0)
		{
			tree[len++] = (uint8_t) (hex(p[0]) << 4 | hex(p[1]));
			p += 2;
		}
		if (len > 1 && tree[0] == FW_TREE_VERSION && (*p == '\n' || *p == '\0'))
			out = tree_strip(tree + 1, len - 1, plain, sizeof(plain));
		printf("%s ", line);
		if (out < 0)
			printf("DAMAGED");
		for (long i = 0; i < out; i++)
			printf("%02x", plain[i]);
		printf("\n");
	}
	return 0;
}
