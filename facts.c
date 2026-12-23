/*-------------------------------------------------------------------------
 *
 * facts.c
 *		What a statement touches: its tables with what it does to them, and
 *		the functions it calls.  Learning records them as known objects.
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

#include "access/sysattr.h"
#include "catalog/namespace.h"
#include "mb/pg_wchar.h"
#include "nodes/parsenodes.h"
#include "utils/acl.h"
#include "utils/builtins.h"
#include "utils/lsyscache.h"

#include "sql_firewall.h"

/*
 * Convert text between encodings without ever failing: a name or a statement
 * that doesn't fit must not stop a worker, a view or the statement itself.
 * Text that can't be converted keeps its ASCII, with other bytes as \xNN.
 */
char *
fw_convert(const char *text, int len, int from, int to)
{
	StringInfoData out;
	bool		ascii = true;

	for (int i = 0; ascii && i < len; i++)
		ascii = !IS_HIGHBIT_SET(text[i]);
	/* SQL_ASCII takes any bytes */
	if (ascii || to == PG_SQL_ASCII)
		return pnstrdup(text, len);

	if (from == to || from == PG_SQL_ASCII)
	{
		if (pg_encoding_verifymbstr(to, text, len) == len)
			return pnstrdup(text, len);
	}
	else
	{
		Oid			proc = FindDefaultConversionProc(from, to);

		if (OidIsValid(proc))
		{
			Size		size = (Size) len * MAX_CONVERSION_GROWTH + 1;
			char	   *result = palloc(size);

			if (pg_do_encoding_conversion_buf(proc, from, to,
											  (unsigned char *) text, len,
											  (unsigned char *) result,
											  (int) size, true) == len)
				return result;
			pfree(result);
		}
	}

	/* every byte of a multibyte character has its high bit set */
	initStringInfo(&out);
	for (int i = 0; i < len; i++)
	{
		if (IS_HIGHBIT_SET(text[i]))
			appendStringInfo(&out, "\\x%02x", (unsigned char) text[i]);
		else
			appendStringInfoChar(&out, text[i]);
	}
	return out.data;
}

/* The name of a function or relation, qualified and quoted; NULL if dropped. */
static const char *
object_name(Oid nsp, const char *name)
{
	char	   *schema = get_namespace_name(nsp);

	if (schema == NULL || name == NULL)
		return NULL;
	return quote_qualified_identifier(schema, name);
}

static FwUse *
add_use(List **uses, FwAction action, const char *name)
{
	FwUse	   *use;
	ListCell   *lc;
	char	   *utf8 = fw_convert(name, strlen(name), GetDatabaseEncoding(), PG_UTF8);

	/* too long to keep, which only names of many non-ASCII bytes are */
	if (strlen(utf8) >= FW_OBJECT_NAME_LEN)
		return NULL;
	/* a statement may name a table twice */
	foreach(lc, *uses)
	{
		use = lfirst(lc);
		if (use->action == action && strcmp(use->name, utf8) == 0)
			return use;
	}
	use = palloc0(sizeof(FwUse));
	use->action = action;
	use->name = pstrdup(utf8);
	*uses = lappend(*uses, use);
	return use;
}

/*
 * A table used with one action, and the columns named for it, as in the plan's
 * bit sets.  The whole row is "*".
 */
static void
add_columns(List **uses, FwAction action, const char *table, Oid relid,
			const Bitmapset *columns)
{
	FwUse	   *use = add_use(uses, action, table);
	int			bit = -1;

	if (use == NULL)
		return;
	while ((bit = bms_next_member(columns, bit)) >= 0)
	{
		AttrNumber	number = bit + FirstLowInvalidHeapAttributeNumber;
		char	   *name = number == InvalidAttrNumber ? "*" :
			get_attname(relid, number, true);
		char	   *utf8;
		ListCell   *lc;

		if (name == NULL)
			continue;
		utf8 = fw_convert(name, strlen(name), GetDatabaseEncoding(), PG_UTF8);
		if (strlen(utf8) >= NAMEDATALEN)
			continue;
		foreach(lc, use->columns)
			if (strcmp(lfirst(lc), utf8) == 0)
				break;
		if (lc == NULL)
			use->columns = lappend(use->columns, pstrdup(utf8));
	}
}

/*
 * One table with the permissions the statement needs on it.  FOR UPDATE and
 * FOR SHARE ask for UPDATE too, but change no column.
 */
static void
add_table(List **uses, Oid relid, AclMode perms, const Bitmapset *selected,
		  const Bitmapset *inserted, const Bitmapset *updated)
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
		add_columns(uses, FW_USE_SELECT, name, relid, selected);
	if (perms & ACL_INSERT)
		add_columns(uses, FW_USE_INSERT, name, relid, inserted);
	if ((perms & ACL_UPDATE) && !bms_is_empty(updated))
		add_columns(uses, FW_USE_UPDATE, name, relid, updated);
	if (perms & ACL_DELETE)
		add_use(uses, FW_USE_DELETE, name);
}

/*
 * The uses of a statement about to start, as a list of FwUse.
 * functions holds the OIDs collected when it was planned.  Reads catalogs.
 */
List *
fw_collect_uses(const PlannedStmt *pstmt, const List *functions)
{
	List	   *uses = NIL;
	ListCell   *lc;

	/*
	 * Entries without permissions of their own are partitions and inheritance
	 * children; a user to check as means the entry is behind a view.
	 */
#if PG_VERSION_NUM >= 160000
	foreach(lc, pstmt->permInfos)
	{
		const RTEPermissionInfo *info = lfirst_node(RTEPermissionInfo, lc);

		if (!OidIsValid(info->checkAsUser))
			add_table(&uses, info->relid, info->requiredPerms,
					  info->selectedCols, info->insertedCols,
					  info->updatedCols);
	}
#else
	foreach(lc, pstmt->rtable)
	{
		const RangeTblEntry *rte = lfirst_node(RangeTblEntry, lc);

		if (OidIsValid(rte->relid) && !OidIsValid(rte->checkAsUser))
			add_table(&uses, rte->relid, rte->requiredPerms, rte->selectedCols,
					  rte->insertedCols, rte->updatedCols);
	}
#endif

	foreach(lc, functions)
	{
		Oid			funcid = lfirst_oid(lc);
		const char *name = object_name(get_func_namespace(funcid),
									   get_func_name(funcid));

		if (name)
			add_use(&uses, FW_USE_FUNCTION, name);
	}
	return uses;
}

const char *
fw_action_name(FwAction action)
{
	static const char *const names[] = {
		"select", "insert", "update", "delete", "function"
	};

	return names[action];
}

/* The uses as they are logged, or NULL if there are none. */
char *
fw_uses_text(const List *uses)
{
	StringInfoData out;
	ListCell   *lc;

	if (uses == NIL)
		return NULL;
	initStringInfo(&out);
	foreach(lc, uses)
	{
		const FwUse *use = lfirst(lc);

		appendStringInfo(&out, "%s%s %s", out.len ? ", " : "",
						 fw_action_name(use->action),
						 fw_convert(use->name, strlen(use->name), PG_UTF8,
									GetDatabaseEncoding()));
	}
	return out.data;
}
