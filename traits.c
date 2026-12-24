/*-------------------------------------------------------------------------
 *
 * traits.c
 *		What keeps a statement from being listed for approval, and the
 *		functions it calls.
 *
 * Not checks: those are in the rules module.  Like them, this must depend only
 * on what the fingerprint encodes.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "catalog/pg_namespace.h"
#include "catalog/pg_proc.h"
#include "nodes/nodeFuncs.h"
#include "utils/lsyscache.h"

#include "sql_firewall_rules.h"

typedef struct Traits
{
	uint32		flags;
	List	   *functions;		/* OIDs worth telling apart */
} Traits;

/*
 * Every function a node calls.  Those that only compute from their arguments
 * and come with PostgreSQL are not worth keeping.
 */
static bool
note_function(Oid funcid, void *context)
{
	Traits	   *found = context;

	if (func_volatile(funcid) == PROVOLATILE_VOLATILE)
		found->flags |= FW_TRAIT_VOLATILE;
	else if (get_func_namespace(funcid) == PG_CATALOG_NAMESPACE &&
			 func_volatile(funcid) == PROVOLATILE_IMMUTABLE)
		return false;
	found->functions = list_append_unique_oid(found->functions, funcid);
	return false;				/* keep looking */
}

/*
 * Views and row-level security conditions are left out: their owners wrote
 * them, not the statement's author.
 */
static bool
traits_walker(Node *node, void *context)
{
	Traits	   *found = context;

	if (node == NULL)
		return false;
	if (IsA(node, Query))
	{
		Query	   *query = (Query *) node;
		ListCell   *lc;

		if (query->rowMarks != NIL)
			found->flags |= FW_TRAIT_LOCKS;
		if (query->hasModifyingCTE)
			found->flags |= FW_TRAIT_WRITING_CTE;
		/* CTEs first, then the rest: the order in which uses are stored */
		foreach(lc, query->cteList)
			(void) traits_walker(lfirst_node(CommonTableExpr, lc)->ctequery,
								 context);
		foreach(lc, query->rtable)
		{
			RangeTblEntry *rte = lfirst_node(RangeTblEntry, lc);

			if (rte->rtekind == RTE_SUBQUERY && !fw_is_view(rte))
				(void) traits_walker((Node *) rte->subquery, context);
			else if (rte->rtekind == RTE_FUNCTION)
				(void) traits_walker((Node *) rte->functions, context);
			else if (rte->rtekind == RTE_VALUES)
				(void) traits_walker((Node *) rte->values_lists, context);
			else if (rte->rtekind == RTE_TABLEFUNC)
				(void) traits_walker((Node *) rte->tablefunc, context);
		}
		return query_tree_walker(query, traits_walker, context,
								 QTW_IGNORE_RANGE_TABLE | QTW_IGNORE_CTE_SUBQUERIES);
	}
	/* row-level security's conditions on new rows */
	if (IsA(node, WithCheckOption))
		return false;
	/* also the functions behind operators and casts */
	(void) check_functions_in_node(node, note_function, context);
	return expression_tree_walker(node, traits_walker, context);
}

/* The traits of a rewritten query, and the OIDs of the functions it calls. */
uint32
fw_find_traits(const Query *query, List **functions)
{
	Traits		found = {0, NIL};

	(void) traits_walker((Node *) query, &found);
	*functions = found.functions;
	return found.flags;
}
