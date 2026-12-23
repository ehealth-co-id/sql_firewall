/*-------------------------------------------------------------------------
 *
 * facts.c
 *		What a statement touches: its tables with what it does to them, and
 *		the functions it calls.  For now they are only logged.
 *
 * Tables come from the plan's range table, when the statement starts.  A table
 * reached through a view is left out: the view is what the statement used, and
 * the tables behind it are the view owner's business.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include "catalog/namespace.h"
#include "nodes/parsenodes.h"
#include "utils/acl.h"
#include "utils/builtins.h"
#include "utils/lsyscache.h"

#include "sql_firewall.h"

/* The name of a function or relation, qualified and quoted; NULL if dropped. */
static const char *
object_name(Oid nsp, const char *name)
{
	char	   *schema = get_namespace_name(nsp);

	if (schema == NULL || name == NULL)
		return NULL;
	return quote_qualified_identifier(schema, name);
}

static void
add_use(StringInfo out, const char *action, const char *name)
{
	char	   *use = psprintf("%s %s", action, name);

	/* a statement may name a table twice */
	if (out->len > 0)
	{
		char	   *all = psprintf(", %s,", out->data);

		if (strstr(all, psprintf(", %s,", use)))
			return;
		appendStringInfoString(out, ", ");
	}
	appendStringInfoString(out, use);
}

/*
 * One table with the permissions the statement needs on it.  FOR UPDATE and
 * FOR SHARE ask for UPDATE too, but change no column.
 */
static void
add_table(StringInfo out, Oid relid, AclMode perms, const Bitmapset *updated)
{
	const char *name;
	Oid			nsp = get_rel_namespace(relid);

	/* the session's own temporary tables */
	if (isTempNamespace(nsp))
		return;
	name = object_name(nsp, get_rel_name(relid));
	if (name == NULL)
		return;
	if (perms & ACL_SELECT)
		add_use(out, "select", name);
	if (perms & ACL_INSERT)
		add_use(out, "insert", name);
	if ((perms & ACL_UPDATE) && !bms_is_empty(updated))
		add_use(out, "update", name);
	if (perms & ACL_DELETE)
		add_use(out, "delete", name);
}

/*
 * The uses of a statement about to start, separated by commas; NULL if none.
 * functions holds the OIDs collected when it was planned.  Reads catalogs.
 */
char *
fw_describe_uses(const PlannedStmt *pstmt, const List *functions)
{
	StringInfoData out;
	ListCell   *lc;

	initStringInfo(&out);

	/*
	 * Entries without permissions of their own are partitions and inheritance
	 * children; a user to check as means the entry is behind a view.
	 */
#if PG_VERSION_NUM >= 160000
	foreach(lc, pstmt->permInfos)
	{
		const RTEPermissionInfo *info = lfirst_node(RTEPermissionInfo, lc);

		if (!OidIsValid(info->checkAsUser))
			add_table(&out, info->relid, info->requiredPerms,
					  info->updatedCols);
	}
#else
	foreach(lc, pstmt->rtable)
	{
		const RangeTblEntry *rte = lfirst_node(RangeTblEntry, lc);

		if (OidIsValid(rte->relid) && !OidIsValid(rte->checkAsUser))
			add_table(&out, rte->relid, rte->requiredPerms, rte->updatedCols);
	}
#endif

	foreach(lc, functions)
	{
		Oid			funcid = lfirst_oid(lc);
		const char *name = object_name(get_func_namespace(funcid),
									   get_func_name(funcid));

		if (name)
			add_use(&out, "function", name);
	}
	return out.len ? out.data : NULL;
}
