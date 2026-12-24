/*-------------------------------------------------------------------------
 *
 * sql_firewall_rules.c
 *		The rules module: risk checks, and which other rules may allow a
 *		statement.  See sql_firewall_rules.h for what they must keep to.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "fmgr.h"
#include "access/transam.h"
#include "nodes/makefuncs.h"
#include "parser/parse_coerce.h"
#include "parser/parse_collate.h"
#include "parser/parse_node.h"
#include "parser/parse_oper.h"
#include "utils/memutils.h"
#include "utils/syscache.h"

#include "sql_firewall_rules.h"

#include "risk.c"

PG_MODULE_MAGIC;

/* ---------------- a list of many also allows one item ---------------- */

/*
 * "x IN (1)" is parsed as "x = 1", so it is not the statement "x IN (1, 2)" is.
 * But a rule for the latter allows any values, "x IN (1, 1)" among them, and
 * that means the same.  So the key is the digest of the list form, built the
 * way the parser does.  The same goes for NOT IN and <>.
 */
#define MAX_SINGLES	3			/* each may or may not have been a list */

typedef struct Singles
{
	uint32		chosen;			/* bit i: make single number i a list */
	bool		untyped;		/* take the values for untyped literals */
	int			seen;
	bool		differs;		/* untyped makes a difference */
	bool		failed;
} Singles;

/* A constant or parameter, possibly converted, as in fingerprint.c. */
static bool
is_value(const Node *node)
{
	for (;;)
	{
		if (IsA(node, RelabelType))
			node = (const Node *) ((const RelabelType *) node)->arg;
		else if (IsA(node, FuncExpr) &&
				 ((const FuncExpr *) node)->funcformat == COERCE_IMPLICIT_CAST &&
				 list_length(((const FuncExpr *) node)->args) == 1)
			node = linitial(((const FuncExpr *) node)->args);
		else
			break;
	}
	return IsA(node, Const) ||
		(IsA(node, Param) && ((const Param *) node)->paramkind == PARAM_EXTERN);
}

static bool
is_single(const OpExpr *op)
{
	char	   *name;

	if (list_length(op->args) != 2 || !is_value(lsecond(op->args)) ||
		is_value(linitial(op->args)))
		return false;
	name = get_opname(op->opno);
	if (!name || (strcmp(name, "=") != 0 && strcmp(name, "<>") != 0))
		return false;
	/* what others mean by = is not known */
	return op->opno < FirstGenbkiObjectId;
}

/*
 * The operands as they were before "=" converted them.  On a varchar column, 'a'
 * becomes text in "x = 'a'", but varchar in a list, and only then the whole list
 * becomes text.  A value that was text from the start can't be told apart, so
 * both are tried.
 */
static void
unconvert(Node **left, Node **value, Singles *singles)
{
	const RelabelType *relabel = (const RelabelType *) *left;
	Oid			type;

	if (!IsA(*left, RelabelType) ||
		relabel->relabelformat != COERCE_IMPLICIT_CAST)
		return;
	*left = (Node *) relabel->arg;
	type = exprType(*left);
	if (IsA(*value, Const) && ((Const *) *value)->consttype == relabel->resulttype)
	{
		Const	   *copy = copyObject((Const *) *value);

		copy->consttype = type;
		copy->constcollid = get_typcollation(type);
		if (singles->untyped)
			*value = (Node *) copy;
	}
	else if (IsA(*value, Param) &&
			 ((Param *) *value)->paramtype == relabel->resulttype)
	{
		Param	   *copy = copyObject((Param *) *value);

		copy->paramtype = type;
		copy->paramcollid = get_typcollation(type);
		if (singles->untyped)
			*value = (Node *) copy;
	}
	else
		return;
	singles->differs = true;
}

/* What transformAExprIn() makes of "left IN (value, ...)", or NULL. */
static Node *
make_list(const OpExpr *op, Singles *singles)
{
	ParseState *pstate = make_parsestate(NULL);
	Node	   *left = linitial(op->args);
	Node	   *value = lsecond(op->args);
	char	   *name = get_opname(op->opno);
	List	   *names = list_make2(makeString("pg_catalog"), makeString(name));
	List	   *both;
	ArrayExpr  *array;
	Node	   *result;
	Oid			type;
	Operator	found;

	unconvert(&left, &value, singles);
	both = list_make2(left, value);
	type = select_common_type(pstate, both, NULL, NULL);
	if (!OidIsValid(type) || !verify_common_type(type, both) ||
		type == RECORDOID || !OidIsValid(get_array_type(type)))
		return NULL;
	/* make_scalar_array_op() would fail the statement */
	found = oper(pstate, names, exprType(left), type, true, -1);
	if (!found)
		return NULL;
	ReleaseSysCache(found);

	array = makeNode(ArrayExpr);
	array->array_typeid = get_array_type(type);
	array->element_typeid = type;
	array->elements = list_make1(coerce_to_common_type(pstate, value, type,
													   "IN"));
	array->location = -1;
	result = (Node *) make_scalar_array_op(pstate, names,
										   strcmp(name, "=") == 0,
										   left, (Node *) array, -1);
	assign_expr_collations(pstate, result);
	free_parsestate(pstate);
	return result;
}

static Node *
list_mutator(Node *node, void *context)
{
	Singles    *singles = context;
	Node	   *result;

	if (node == NULL)
		return NULL;
	if (IsA(node, Query))
		return (Node *) query_tree_mutator((Query *) node, list_mutator,
										   context, 0);
	result = expression_tree_mutator(node, list_mutator, context);
	if (IsA(result, OpExpr) && is_single((OpExpr *) result))
	{
		int			number = singles->seen++;

		if (number < MAX_SINGLES && (singles->chosen & (1 << number)))
		{
			result = make_list((OpExpr *) result, singles);
			if (!result)
			{
				singles->failed = true;
				return node;
			}
		}
	}
	return result;
}

/* The digests of the statement with some of its singles made lists. */
static int
keys(const Query *query, FwDigestFn digest, uint8 (*out)[FW_DIGEST_LEN],
	 int max)
{
	MemoryContext scratch = AllocSetContextCreate(CurrentMemoryContext,
												  "sql_firewall rules",
												  ALLOCSET_DEFAULT_SIZES);
	MemoryContext old = MemoryContextSwitchTo(scratch);
	Singles		all = {0};
	bool		differs = false;
	int			count = 0;

	(void) list_mutator((Node *) query, &all);
	if (all.seen <= MAX_SINGLES)
		for (int untyped = 0; untyped <= (differs ? 1 : 0); untyped++)
			for (uint32 chosen = 1; chosen < (1u << all.seen); chosen++)
			{
				Singles		some = {.chosen = chosen,.untyped = untyped != 0};
				Node	   *changed = list_mutator((Node *) query, &some);
				bool		known = false;

				differs |= some.differs;
				if (some.failed || count >= max ||
					!digest((Query *) changed, out[count]))
					continue;
				for (int i = 0; i < count; i++)
					known |= memcmp(out[i], out[count], FW_DIGEST_LEN) == 0;
				if (!known)
					count++;
			}

	MemoryContextSwitchTo(old);
	MemoryContextDelete(scratch);
	return count;
}

/* ---------------- the module ---------------- */

#ifndef FW_KEYS_REPORT_ONLY
#define FW_KEYS_REPORT_ONLY true
#endif

const FwRules *
sql_firewall_rules(void)
{
	static const FwRules rules = {
		.abi = FW_RULES_ABI,
		.build = FW_RULES_BUILD,
		.checks = checks,
		.assess = assess,
		.keys = keys,
		.keys_report_only = FW_KEYS_REPORT_ONLY,
	};

	return &rules;
}
