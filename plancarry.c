/*-------------------------------------------------------------------------
 *
 * plancarry.c
 *		Carry a statement's digest on its PlannedStmt, so that cached plans
 *		keep it.
 *
 * PostgreSQL 19 has PlannedStmt.extension_state for this.  Before that, the
 * digest is split over PlanInvalItems with a cacheId that no system cache
 * uses: the plan cache copies them and never matches them.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "nodes/plannodes.h"
#if PG_VERSION_NUM >= 190000
#include "nodes/makefuncs.h"
#include "nodes/value.h"
#endif

#include "sql_firewall.h"

#define FW_CARRIER_ID	(-0x4657)
#define FW_RISK_CARRIER_ID	(-0x4658)
#define FW_FUNCTION_CARRIER_ID	(-0x4659)
#define FW_SPLIT_CARRIER_ID	(-0x465A)	/* the base, then the filters */
#define FW_KEY_CARRIER_ID	(-0x465B)

/* digest number i of a split: the base is the first */
static const uint8 *
split_digest(const FwSplit *split, int i)
{
	return i == 0 ? split->base : split->filters[i - 1];
}

/* Put 4 bytes of digest number i of a split, at offset 4 * word. */
static void
set_split_word(FwSplit *split, int i, int word, uint32 value)
{
	if (i > FW_MAX_FILTERS)
		return;
	memcpy((uint8 *) split_digest(split, i) + 4 * word, &value, 4);
}

#define WORDS_PER_DIGEST	(FW_DIGEST_LEN / 4)

/* The same for the keys, whose count grows with them. */
static void
set_key_word(FwKeys *keys, int words, uint32 value)
{
	int			i = words / WORDS_PER_DIGEST;

	if (i >= FW_MAX_KEYS)
		return;
	memcpy(keys->digests[i] + 4 * (words % WORDS_PER_DIGEST), &value, 4);
	keys->count = (words + 1) / WORDS_PER_DIGEST;
}

static uint32
get_key_word(const FwKeys *keys, int word)
{
	uint32		value;

	memcpy(&value, keys->digests[word / WORDS_PER_DIGEST] +
		   4 * (word % WORDS_PER_DIGEST), 4);
	return value;
}

static void
end_split(FwSplit *split, int words)
{
	if (words >= WORDS_PER_DIGEST)
	{
		split->split = true;
		split->nfilters = Min(words / WORDS_PER_DIGEST - 1, FW_MAX_FILTERS);
	}
}

void
fw_plan_attach(PlannedStmt *pstmt, const uint8 *digest, uint32 risks,
			   const List *functions, const FwSplit *split,
			   const FwKeys *keys)
{
	int			key_words = keys->count * WORDS_PER_DIGEST;
	int			split_words = split->split ?
		(split->nfilters + 1) * WORDS_PER_DIGEST : 0;

#if PG_VERSION_NUM >= 190000
	char	   *hex = palloc(FW_DIGEST_LEN * 2 + 1);

	for (int i = 0; i < FW_DIGEST_LEN; i++)
		sprintf(hex + i * 2, "%02x", digest[i]);
	pstmt->extension_state = lappend(pstmt->extension_state,
									 makeDefElem("sql_firewall",
												 (Node *) makeString(hex), -1));
	pstmt->extension_state = lappend(pstmt->extension_state,
									 makeDefElem("sql_firewall_risks",
												 (Node *) makeInteger(risks), -1));
	for (int i = 0; i < split_words; i++)
	{
		uint32		word;

		memcpy(&word, split_digest(split, i / WORDS_PER_DIGEST) +
			   4 * (i % WORDS_PER_DIGEST), 4);
		pstmt->extension_state = lappend(pstmt->extension_state,
										 makeDefElem("sql_firewall_split",
													 (Node *) makeInteger((int32) word),
													 -1));
	}
	for (int i = 0; i < key_words; i++)
		pstmt->extension_state = lappend(pstmt->extension_state,
										 makeDefElem("sql_firewall_key",
													 (Node *) makeInteger((int32) get_key_word(keys, i)),
													 -1));
	if (functions != NIL)
		pstmt->extension_state = lappend(pstmt->extension_state,
										 makeDefElem("sql_firewall_functions",
													 (Node *) list_copy(functions),
													 -1));
#else
	ListCell   *function;

	/* one allocation: the digests take many items */
	int			digest_words = FW_DIGEST_LEN / 4;
	PlanInvalItem *items = palloc0((1 + split_words + key_words +
									digest_words) *
								   sizeof(PlanInvalItem));
	PlanInvalItem *item = items;

	for (int i = 0; i < 1 + split_words + key_words + digest_words; i++)
		items[i].type = T_PlanInvalItem;

	item->cacheId = FW_RISK_CARRIER_ID;
	item->hashValue = risks;
	pstmt->invalItems = lappend(pstmt->invalItems, item++);

	foreach(function, functions)
	{
		PlanInvalItem *called = makeNode(PlanInvalItem);

		called->cacheId = FW_FUNCTION_CARRIER_ID;
		called->hashValue = lfirst_oid(function);
		pstmt->invalItems = lappend(pstmt->invalItems, called);
	}

	for (int i = 0; i < split_words; i++)
	{
		item->cacheId = FW_SPLIT_CARRIER_ID;
		memcpy(&item->hashValue, split_digest(split, i / WORDS_PER_DIGEST) +
			   4 * (i % WORDS_PER_DIGEST), 4);
		pstmt->invalItems = lappend(pstmt->invalItems, item++);
	}

	for (int i = 0; i < key_words; i++)
	{
		item->cacheId = FW_KEY_CARRIER_ID;
		item->hashValue = get_key_word(keys, i);
		pstmt->invalItems = lappend(pstmt->invalItems, item++);
	}

	for (int i = 0; i < digest_words; i++)
	{
		item->cacheId = FW_CARRIER_ID;
		memcpy(&item->hashValue, digest + 4 * i, 4);
		pstmt->invalItems = lappend(pstmt->invalItems, item++);
	}
#endif
}

#if PG_VERSION_NUM >= 190000
static bool
read_hex(const char *hex, uint8 *digest)
{
	if (strlen(hex) != FW_DIGEST_LEN * 2)
		return false;
	for (int i = 0; i < FW_DIGEST_LEN; i++)
	{
		unsigned int byte;

		if (sscanf(hex + i * 2, "%2x", &byte) != 1)
			return false;
		digest[i] = byte;
	}
	return true;
}
#endif

/*
 * Returns false if the plan carries no digest.  *risks is zero if it carries
 * no flags.
 */
bool
fw_plan_fetch(const PlannedStmt *pstmt, uint8 *digest, uint32 *risks,
			  List **functions, FwSplit *split, FwKeys *keys)
{
	ListCell   *lc;
	int			words = 0;
	int			key_words = 0;

	*risks = 0;
	*functions = NIL;
	memset(split, 0, sizeof(*split));
	keys->count = 0;

#if PG_VERSION_NUM >= 190000
	foreach(lc, pstmt->extension_state)
	{
		DefElem    *item = lfirst_node(DefElem, lc);

		if (strcmp(item->defname, "sql_firewall_risks") == 0)
			*risks = intVal(item->arg);
		else if (strcmp(item->defname, "sql_firewall_functions") == 0)
			*functions = (List *) item->arg;
		else if (strcmp(item->defname, "sql_firewall_key") == 0)
			set_key_word(keys, key_words++, (uint32) intVal(item->arg));
		else if (strcmp(item->defname, "sql_firewall_split") == 0)
		{
			set_split_word(split, words / WORDS_PER_DIGEST,
						   words % WORDS_PER_DIGEST, (uint32) intVal(item->arg));
			words++;
		}
	}
	end_split(split, words);
	foreach(lc, pstmt->extension_state)
	{
		DefElem    *item = lfirst_node(DefElem, lc);
		const char *hex;

		if (strcmp(item->defname, "sql_firewall") != 0)
			continue;
		hex = strVal(item->arg);
		return read_hex(hex, digest);
	}
	return false;
#else
	int			len = 0;

	foreach(lc, pstmt->invalItems)
	{
		PlanInvalItem *item = lfirst_node(PlanInvalItem, lc);

		if (item->cacheId == FW_CARRIER_ID && len < FW_DIGEST_LEN)
		{
			memcpy(digest + len, &item->hashValue, 4);
			len += 4;
		}
		else if (item->cacheId == FW_RISK_CARRIER_ID)
			*risks = item->hashValue;
		else if (item->cacheId == FW_FUNCTION_CARRIER_ID)
			*functions = lappend_oid(*functions, item->hashValue);
		else if (item->cacheId == FW_KEY_CARRIER_ID)
			set_key_word(keys, key_words++, item->hashValue);
		else if (item->cacheId == FW_SPLIT_CARRIER_ID)
		{
			set_split_word(split, words / WORDS_PER_DIGEST,
						   words % WORDS_PER_DIGEST, item->hashValue);
			words++;
		}
	}
	end_split(split, words);
	return len == FW_DIGEST_LEN;
#endif
}
