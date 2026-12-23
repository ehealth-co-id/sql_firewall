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

void
fw_plan_attach(PlannedStmt *pstmt, const uint8 *digest, uint32 risks,
			   const List *functions)
{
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
	if (functions != NIL)
		pstmt->extension_state = lappend(pstmt->extension_state,
										 makeDefElem("sql_firewall_functions",
													 (Node *) list_copy(functions),
													 -1));
#else
	ListCell   *function;

	PlanInvalItem *flags = makeNode(PlanInvalItem);

	flags->cacheId = FW_RISK_CARRIER_ID;
	flags->hashValue = risks;
	pstmt->invalItems = lappend(pstmt->invalItems, flags);

	foreach(function, functions)
	{
		PlanInvalItem *item = makeNode(PlanInvalItem);

		item->cacheId = FW_FUNCTION_CARRIER_ID;
		item->hashValue = lfirst_oid(function);
		pstmt->invalItems = lappend(pstmt->invalItems, item);
	}

	for (int i = 0; i < FW_DIGEST_LEN; i += 4)
	{
		PlanInvalItem *item = makeNode(PlanInvalItem);

		item->cacheId = FW_CARRIER_ID;
		memcpy(&item->hashValue, digest + i, 4);
		pstmt->invalItems = lappend(pstmt->invalItems, item);
	}
#endif
}

/*
 * Returns false if the plan carries no digest.  *risks is zero if it carries
 * no flags.
 */
bool
fw_plan_fetch(const PlannedStmt *pstmt, uint8 *digest, uint32 *risks,
			  List **functions)
{
	ListCell   *lc;

	*risks = 0;
	*functions = NIL;

#if PG_VERSION_NUM >= 190000
	foreach(lc, pstmt->extension_state)
	{
		DefElem    *item = lfirst_node(DefElem, lc);

		if (strcmp(item->defname, "sql_firewall_risks") == 0)
			*risks = intVal(item->arg);
		else if (strcmp(item->defname, "sql_firewall_functions") == 0)
			*functions = (List *) item->arg;
	}
	foreach(lc, pstmt->extension_state)
	{
		DefElem    *item = lfirst_node(DefElem, lc);
		const char *hex;

		if (strcmp(item->defname, "sql_firewall") != 0)
			continue;
		hex = strVal(item->arg);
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
	}
	return len == FW_DIGEST_LEN;
#endif
}
