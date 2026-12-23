/*-------------------------------------------------------------------------
 *
 * template.c
 *		Templates formed from approved rules, and the parents a person approves.
 *
 * Applications build queries with optional conditions.  The approved rules of
 * one owner and base form a template: the filters they all have are its core,
 * and the others are optional.  A statement fits if it has the whole core, at
 * least the filters of one rule, and beyond that only filters that two rules
 * have.  Flagged rules are left out, and refusing one turns the template off.
 * A template is confirmed once two rules fitted the one formed from the rules
 * of earlier days.  Fitting shows that a template is useful, not that what it
 * allows is safe.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <limits.h>

#include "utils/hsearch.h"

#include "sql_firewall.h"

/* How many of a statement's filters are this one? */
static int
times(const uint8 *filter, const FwSplit *split)
{
	int			n = 0;

	for (int i = 0; i < split->nfilters; i++)
		if (memcmp(split->filters[i], filter, FW_DIGEST_LEN) == 0)
			n++;
	return n;
}

/* Has the statement all the filters of the other? */
static bool
contains(const FwSplit *split, const FwSplit *other)
{
	for (int i = 0; i < other->nfilters; i++)
		if (times(other->filters[i], other) > times(other->filters[i], split))
			return false;
	return true;
}

static bool
eligible(const FwMember *member, int before)
{
	return !member->flagged && !member->refused && member->day < before;
}

/*
 * The filters that all eligible rules have.  Returns the number of eligible
 * rules.
 */
static int
core_of(const FwMember *members, int count, int before, FwSplit *core)
{
	const FwSplit *first = NULL;
	int			n = 0;

	memset(core, 0, sizeof(*core));
	core->split = true;
	for (int i = 0; i < count; i++)
		if (eligible(&members[i], before))
		{
			if (!first)
				first = &members[i].split;
			n++;
		}
	for (int f = 0; first && f < first->nfilters; f++)
	{
		const uint8 *filter = first->filters[f];
		int			least = times(filter, first);

		/* taken already, with all its copies */
		if (times(filter, core) > 0)
			continue;
		for (int i = 0; i < count; i++)
			if (eligible(&members[i], before))
				least = Min(least, times(filter, &members[i].split));
		while (least-- > 0)
			memcpy(core->filters[core->nfilters++], filter, FW_DIGEST_LEN);
	}
	return n;
}

/* Does the statement fit the template of the rules of days before that one? */
static FwVerdict
fits(const FwSplit *split, const FwMember *members, int count, int before)
{
	FwSplit		core;

	if (core_of(members, count, before, &core) < 2 || core.nfilters == 0)
		return FW_TPL_NONE;
	if (!contains(split, &core))
		return FW_TPL_UNSUPPORTED;
	for (int r = 0; r < count; r++)
	{
		bool		supported = true;

		if (!eligible(&members[r], before) ||
			!contains(split, &members[r].split))
			continue;
		for (int f = 0; supported && f < split->nfilters; f++)
		{
			const uint8 *filter = split->filters[f];
			int			want = times(filter, split);
			int			support = 0;

			if (want <= times(filter, &members[r].split))
				continue;
			for (int i = 0; i < count; i++)
				if (eligible(&members[i], before) &&
					times(filter, &members[i].split) >= want)
					support++;
			supported = support >= 2;
		}
		if (supported)
			return FW_TPL_FITS;
	}
	return FW_TPL_UNSUPPORTED;
}

/* Could the core alone be approved? */
static bool
is_parent(const FwMember *members, int count, const FwSplit *core)
{
	for (int i = 0; i < count; i++)
		for (int f = 0; eligible(&members[i], INT_MAX) &&
			 f < members[i].split.nfilters; f++)
		{
			const uint8 *filter = members[i].split.filters[f];

			if (times(filter, &members[i].split) <= times(filter, core))
				continue;
			for (int j = 0; j < count; j++)
				if (j != i && eligible(&members[j], INT_MAX) &&
					times(filter, &members[j].split) > times(filter, core))
					return false;
		}
	return true;
}

/* What the rules of one owner and base amount to. */
void
fw_template_describe(const FwMember *members, int count, FwTemplateInfo *info)
{
	int			first = INT_MAX;
	int			second = INT_MAX;

	memset(info, 0, sizeof(*info));
	info->rules = core_of(members, count, INT_MAX, &info->core);
	for (int i = 0; i < count; i++)
	{
		if (members[i].refused)
			info->refused = true;
		if (!eligible(&members[i], INT_MAX) ||
			fits(&members[i].split, members, count,
				 members[i].day) != FW_TPL_FITS)
			continue;
		info->confirmations++;
		if (members[i].day < first)
		{
			second = first;
			first = members[i].day;
		}
		else if (members[i].day < second)
			second = members[i].day;
	}
	if (info->confirmations >= 2)
		info->confirmed_day = second;
	info->parent = info->rules >= 3 && info->core.nfilters > 0 &&
		is_parent(members, count, &info->core);
}

static FwVerdict
match(const FwKey *owner, const FwSplit *split, int *confirmations)
{
	FwMember   *members = palloc(FW_MAX_GROUP * sizeof(FwMember));
	bool		refused;
	int			count = fw_store_members(owner, split->base, members,
										 FW_MAX_GROUP, &refused);
	FwTemplateInfo info;
	FwVerdict	verdict;

	*confirmations = 0;
	if (refused)
		verdict = FW_TPL_REFUSED;
	/* a group that did not fit is not judged by a part of it */
	else if (count >= FW_MAX_GROUP)
		verdict = FW_TPL_NONE;
	else
	{
		fw_template_describe(members, count, &info);
		*confirmations = info.confirmations;
		verdict = fits(split, members, count, INT_MAX);
		if (verdict == FW_TPL_FITS && info.confirmations < 2)
			verdict = FW_TPL_UNCONFIRMED;
	}
	pfree(members);

	return verdict;
}

/*
 * May the template of the statement's owner and base allow it?  Forming one
 * reads every rule, so the answer for a statement is kept until the rules are
 * loaded again.
 */
FwVerdict
fw_template_match(const FwKey *key, const FwSplit *split, int *confirmations)
{
	typedef struct Cached
	{
		FwKey		key;		/* must be first */
		uint64		generation;
		FwVerdict	verdict;
		int			confirmations;
	} Cached;
	static HTAB *cache = NULL;
	uint64		generation = fw_store_generation();
	Cached	   *cached;
	bool		found;

	if (cache && hash_get_num_entries(cache) >= 1000)
	{
		hash_destroy(cache);
		cache = NULL;
	}
	if (!cache)
	{
		HASHCTL		info = {
			.keysize = sizeof(FwKey),
			.entrysize = sizeof(Cached)
		};

		cache = hash_create("sql_firewall templates", 128, &info,
							HASH_ELEM | HASH_BLOBS);
	}
	cached = hash_search(cache, key, HASH_FIND, &found);
	if (!found || cached->generation != generation)
	{
		int			n;
		FwVerdict	verdict = match(key, split, &n);

		cached = hash_search(cache, key, HASH_ENTER, NULL);
		cached->generation = generation;
		cached->verdict = verdict;
		cached->confirmations = n;
	}
	*confirmations = cached->confirmations;
	return cached->verdict;
}

/* A parent is looked up like a rule, under a digest of its parts. */
void
fw_parent_digest(const uint8 *base, const uint8 *filters, int count,
				 uint8 *digest)
{
	char		parts[(FW_MAX_FILTERS + 1) * FW_DIGEST_LEN];

	Assert(count <= FW_MAX_FILTERS);
	memcpy(parts, base, FW_DIGEST_LEN);
	memcpy(parts + FW_DIGEST_LEN, filters, count * FW_DIGEST_LEN);
	fw_sha256(parts, (count + 1) * FW_DIGEST_LEN, digest);
}
