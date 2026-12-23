/*-------------------------------------------------------------------------
 *
 * risk.c
 *		Flag statements that deserve a second look before their rule is kept.
 *
 * The flags are logged and reported; they don't block anything yet.  The ones
 * found here must depend only on what the fingerprint encodes: every statement
 * with a digest then has the same flags.  So the values of constants are never
 * looked at.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "catalog/pg_class.h"
#include "catalog/pg_namespace.h"
#include "catalog/pg_proc.h"
#include "catalog/pg_type.h"
#include "nodes/nodeFuncs.h"
#include "nodes/parsenodes.h"
#include "nodes/primnodes.h"
#include "optimizer/optimizer.h"
#include "utils/lsyscache.h"

#include "sql_firewall.h"

static const struct
{
	uint32		flag;
	const char *name;
}			risk_names[] =

{
	{FW_RISK_NO_WHERE, "no_where"},
	{FW_RISK_CONSTANT_OR, "constant_or"},
	{FW_RISK_CONSTANT_AND, "constant_and"},
	{FW_RISK_UNION, "union"},
	{FW_RISK_LISTED_FUNCTION, "listed_function"},
	{FW_RISK_COMMENT, "comment"},
	{FW_RISK_UNKNOWN_TABLE, "unknown_table"},
	{FW_RISK_UNKNOWN_FUNCTION, "unknown_function"},
	{FW_RISK_UNKNOWN_UTILITY, "unknown_utility"},
	{FW_RISK_UNKNOWN_COLUMN, "unknown_column"},
};

static const struct
{
	uint32		flag;
	const char *name;
}			trait_names[] =

{
	{FW_TRAIT_LOCKS, "locks"},
	{FW_TRAIT_WRITING_CTE, "writing_cte"},
	{FW_TRAIT_VOLATILE, "volatile_function"},
};

/*
 * Functions that delay, run SQL given as text, or reach outside the database's
 * tables.  Matched by name in any schema.  This list only flags; unlike
 * sql_firewall.sensitive_functions it has no part in the digest.
 */
static const char *const listed_functions[] =
{
	"pg_sleep", "pg_sleep_for", "pg_sleep_until",
	"query_to_xml", "query_to_xmlschema", "query_to_xml_and_xmlschema",
	"cursor_to_xml", "cursor_to_xmlschema", "table_to_xml",
	"table_to_xml_and_xmlschema", "schema_to_xml",
	"schema_to_xml_and_xmlschema", "database_to_xml",
	"database_to_xml_and_xmlschema", "ts_stat", "ts_rewrite",
	"dblink", "dblink_connect", "dblink_exec", "dblink_open",
	"dblink_send_query",
	"pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_stat_file",
	"lo_import", "lo_export",
	"pg_cancel_backend", "pg_terminate_backend", "pg_reload_conf",
};

typedef struct Target
{
	int			varno;
	int			depth;
} Target;

typedef struct Assessment
{
	uint32		risks;
	List	   *functions;		/* OIDs worth telling apart */
} Assessment;

static bool assess_walker(Node *node, Assessment *found);

/* Does the expression name a column of the table being changed? */
static bool
target_walker(Node *node, Target *target)
{
	if (node == NULL)
		return false;
	if (IsA(node, Var))
		return ((Var *) node)->varno == target->varno &&
			((Var *) node)->varlevelsup == target->depth;
	/* WHERE CURRENT OF picks one row */
	if (IsA(node, CurrentOfExpr))
		return true;
	if (IsA(node, Query))
	{
		bool		found;

		target->depth++;
		found = query_tree_walker((Query *) node, target_walker, target, 0);
		target->depth--;
		return found;
	}
	return expression_tree_walker(node, target_walker, target);
}

/* Anything that lets a condition differ between rows or executions? */
static bool
varying_walker(Node *node, void *context)
{
	if (node == NULL)
		return false;
	if (IsA(node, Var) || IsA(node, Param) || IsA(node, SubLink) ||
		IsA(node, Aggref) || IsA(node, WindowFunc) ||
		IsA(node, GroupingFunc) || IsA(node, CaseTestExpr))
		return true;
	return expression_tree_walker(node, varying_walker, context);
}

/* Is there a UNION in this tree of set operations? */
static bool
has_union(const Node *node)
{
	const SetOperationStmt *op;

	if (node == NULL || !IsA(node, SetOperationStmt))
		return false;
	op = (const SetOperationStmt *) node;
	return op->op == SETOP_UNION || has_union(op->larg) || has_union(op->rarg);
}

/*
 * Is this the query of a view?  What it holds was written by the view's owner,
 * not by the statement's author.
 */
static bool
is_view(const RangeTblEntry *rte)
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

/*
 * One query and everything below it.  The range table is walked here, so that
 * row-level security conditions, which are the table owner's, are left out.
 */
static void
assess_query(const Query *query, bool recursive_cte, Assessment *found)
{
	const SetOperationStmt *setop = (const SetOperationStmt *) query->setOperations;
	ListCell   *lc;

	if (query->rowMarks != NIL)
		found->risks |= FW_TRAIT_LOCKS;
	if (query->hasModifyingCTE)
		found->risks |= FW_TRAIT_WRITING_CTE;

	if ((query->commandType == CMD_UPDATE || query->commandType == CMD_DELETE) &&
		query->resultRelation > 0)
	{
		Target		target = {query->resultRelation, 0};

		if (!target_walker(query->jointree ? query->jointree->quals : NULL,
						   &target))
			found->risks |= FW_RISK_NO_WHERE;
	}

	/* the UNION that makes a CTE recursive is not one the statement added */
	if (recursive_cte && setop)
	{
		if (has_union(setop->larg) || has_union(setop->rarg))
			found->risks |= FW_RISK_UNION;
	}
	else if (has_union(query->setOperations))
		found->risks |= FW_RISK_UNION;

	foreach(lc, query->cteList)
	{
		CommonTableExpr *cte = lfirst_node(CommonTableExpr, lc);

		if (IsA(cte->ctequery, Query))
			assess_query((Query *) cte->ctequery, cte->cterecursive, found);
	}
	foreach(lc, query->rtable)
	{
		RangeTblEntry *rte = lfirst_node(RangeTblEntry, lc);

		if (rte->rtekind == RTE_SUBQUERY)
		{
			if (!is_view(rte))
				assess_query(rte->subquery, false, found);
		}
		else if (rte->rtekind == RTE_FUNCTION)
			assess_walker((Node *) rte->functions, found);
		else if (rte->rtekind == RTE_VALUES)
			assess_walker((Node *) rte->values_lists, found);
		else if (rte->rtekind == RTE_TABLEFUNC)
			assess_walker((Node *) rte->tablefunc, found);
	}
	(void) query_tree_walker((Query *) query, assess_walker, found,
							 QTW_IGNORE_RANGE_TABLE | QTW_IGNORE_CTE_SUBQUERIES);
}

static bool
is_listed(Oid funcid)
{
	char	   *name = get_func_name(funcid);

	if (name)
		for (int i = 0; i < lengthof(listed_functions); i++)
			if (strcmp(name, listed_functions[i]) == 0)
				return true;
	return false;
}

/*
 * Every function a node calls.  Those that only compute from their arguments
 * and come with PostgreSQL are not worth keeping.
 */
static bool
note_function(Oid funcid, void *context)
{
	Assessment *found = context;

	if (func_volatile(funcid) == PROVOLATILE_VOLATILE)
		found->risks |= FW_TRAIT_VOLATILE;
	if (is_listed(funcid))
		found->risks |= FW_RISK_LISTED_FUNCTION;
	else if (get_func_namespace(funcid) == PG_CATALOG_NAMESPACE &&
			 func_volatile(funcid) == PROVOLATILE_IMMUTABLE)
		return false;
	found->functions = list_append_unique_oid(found->functions, funcid);
	return false;				/* keep looking */
}

/*
 * Flag operands of AND and OR that are the same for every row and execution.
 * A literal boolean that changes nothing, such as OR FALSE, is let through: its
 * value is part of the digest.  Other constants' values are not.
 */
static void
assess_bool(const BoolExpr *expr, uint32 *risks)
{
	bool		is_or = expr->boolop == OR_EXPR;
	ListCell   *lc;

	foreach(lc, expr->args)
	{
		Node	   *operand = lfirst(lc);

		if (varying_walker(operand, NULL) ||
			contain_mutable_functions(operand))
			continue;
		if (IsA(operand, Const) && !((Const *) operand)->constisnull &&
			DatumGetBool(((Const *) operand)->constvalue) != is_or)
			continue;
		*risks |= is_or ? FW_RISK_CONSTANT_OR : FW_RISK_CONSTANT_AND;
	}
}

static bool
assess_walker(Node *node, Assessment *found)
{
	if (node == NULL)
		return false;
	if (IsA(node, Query))
	{
		assess_query((Query *) node, false, found);
		return false;
	}
	/* row-level security's conditions on new rows */
	if (IsA(node, WithCheckOption))
		return false;
	/* "OR 1 = 1", but not "OR owner = current_user" */
	if (IsA(node, BoolExpr) && ((BoolExpr *) node)->boolop != NOT_EXPR)
		assess_bool((BoolExpr *) node, &found->risks);
	/* also the functions behind operators and casts */
	(void) check_functions_in_node(node, note_function, found);
	if (IsA(node, OpExpr))
	{
		const OpExpr *op = (const OpExpr *) node;

		/* a column compared with itself */
		if (op->opresulttype == BOOLOID && list_length(op->args) == 2 &&
			IsA(linitial(op->args), Var) &&
			equal(linitial(op->args), lsecond(op->args)))
			found->risks |= FW_RISK_CONSTANT_OR;
	}
	return expression_tree_walker(node, assess_walker, found);
}

/*
 * The flags of a rewritten query, and in *functions, if not NULL, the OIDs of
 * the functions it calls.
 */
uint32
fw_assess_query(const Query *query, List **functions)
{
	Assessment	found = {FW_RISK_ASSESSED, NIL};

	assess_query(query, false, &found);
	if (functions)
		*functions = found.functions;
	return found.risks;
}

/* The names of the flags separated by commas, or NULL if there are none. */
char *
fw_risk_list(uint32 risks)
{
	StringInfoData out;

	initStringInfo(&out);
	for (int i = 0; i < lengthof(risk_names); i++)
		if (risks & risk_names[i].flag)
			appendStringInfo(&out, "%s%s", out.len ? ", " : "",
							 risk_names[i].name);
	return out.len ? out.data : NULL;
}

/* The names of the traits, like fw_risk_list(). */
char *
fw_trait_list(uint32 risks)
{
	StringInfoData out;

	initStringInfo(&out);
	for (int i = 0; i < lengthof(trait_names); i++)
		if (risks & trait_names[i].flag)
			appendStringInfo(&out, "%s%s", out.len ? ", " : "",
							 trait_names[i].name);
	return out.len ? out.data : NULL;
}

/* The flag of a check's name, or 0 if there is no such check. */
uint32
fw_risk_flag(const char *name)
{
	for (int i = 0; i < lengthof(risk_names); i++)
		if (strcmp(risk_names[i].name, name) == 0)
			return risk_names[i].flag;
	return 0;
}
