/*-------------------------------------------------------------------------
 *
 * sql_firewall_rules.h
 *		What the rules module gives the core.  See docs/rules-module-plan.md.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 *
 *-------------------------------------------------------------------------
 */
#ifndef SQL_FIREWALL_RULES_H
#define SQL_FIREWALL_RULES_H

#include "catalog/pg_class.h"

#include "sql_firewall.h"

/* Change this whenever a module built before could be misread. */
#define FW_RULES_ABI 1

/* The exact digest of a query; false if it has none that may be generalized. */
typedef bool (*FwDigestFn) (const Query *query, uint8 *digest);

/*
 * What the functions return must depend only on what the exact digest covers,
 * so not on the values of constants: the core keeps it for each digest.  They
 * must not change the query.
 */
typedef struct FwRules
{
	int			abi;
	const char *build;			/* for the log */

	/*
	 * Names of the checks, ended by NULL.  At most FW_MODULE_CHECKS, also of
	 * all the modules used since the server started.
	 */
	const char *const *checks;

	/* the checks that fire: 1 << i for checks[i] */
	uint32		(*assess) (const Query *query);

	/*
	 * Digests of other statements whose approved rules may allow this one, or
	 * NULL.  Returns how many, at most max.
	 */
	int			(*keys) (const Query *query, FwDigestFn digest,
						 uint8 (*out)[FW_DIGEST_LEN], int max);
	bool		keys_report_only;	/* log what they would allow */
} FwRules;

/*
 * Is this the query of a view?  What it holds was written by the view's owner,
 * not by the statement's author.
 */
static inline bool
fw_is_view(const RangeTblEntry *rte)
{
#if PG_VERSION_NUM >= 160000
	return rte->relkind == RELKIND_VIEW;
#else
	/*
	 * PostgreSQL 15 forgets that the subquery was a view, but keeps the view's
	 * OLD and NEW entries first in its range table.  No other subquery has a
	 * view there, as every view a statement names is turned into a subquery.
	 */
	const List *rtable = rte->subquery->rtable;

	if (list_length(rtable) < 2)
		return false;
	for (int i = 0; i < 2; i++)
	{
		const RangeTblEntry *entry = list_nth_node(RangeTblEntry, rtable, i);

		if (entry->rtekind != RTE_RELATION || entry->relkind != RELKIND_VIEW)
			return false;
	}
	return true;
#endif
}

/* The one function a module exports. */
typedef const FwRules *(*FwRulesFn) (void);
extern PGDLLEXPORT const FwRules *sql_firewall_rules(void);

/* module.c: the module of this session, or NULL */
extern const FwRules *fw_rules(void);

#endif							/* SQL_FIREWALL_RULES_H */
