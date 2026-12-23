/*
 * Prototype only: object policy and client addresses from security labels.
 *
 * Object label:  'tag'                      one tag per object
 * Role label:    'deny=tag1,tag2 from=local,10.0.0.0/8'   either part optional
 */
#include "postgres.h"
#include "access/sysattr.h"
#include "catalog/objectaccess.h"
#include "catalog/objectaddress.h"
#include "catalog/partition.h"
#include "catalog/pg_authid.h"
#include "catalog/pg_class.h"
#include "catalog/pg_namespace.h"
#include "catalog/pg_proc.h"
#include "commands/seclabel.h"
#include "executor/executor.h"
#include "miscadmin.h"
#include "nodes/parsenodes.h"
#include "utils/builtins.h"
#include "utils/fmgrprotos.h"
#include "utils/guc.h"
#include "utils/inet.h"
#include "utils/lsyscache.h"
#if PG_VERSION_NUM >= 160000
#include "parser/parse_relation.h"
#endif

PG_MODULE_MAGIC;
void		_PG_init(void);

static bool enabled = true;
static ExecutorCheckPerms_hook_type prev_perms;
static object_access_hook_type prev_access;
static ExecutorStart_hook_type prev_start;

static char *
label(Oid classid, Oid objid, int sub)
{
	ObjectAddress a = {.classId = classid,.objectId = objid,.objectSubId = sub};

	return GetSecurityLabel(&a, "sql_firewall");
}

/* Is item in the comma-separated list after key in the role's label? */
static char *
setting(Oid role, const char *key)
{
	char	   *l = label(AuthIdRelationId, role, 0);
	char	   *p = l ? strstr(l, key) : NULL;

	return p ? pnstrdup(p + strlen(key), strcspn(p + strlen(key), " ")) : NULL;
}

static bool
role_denies(Oid role, const char *tag)
{
	char	   *list = setting(role, "deny=");

	for (char *t = list ? strtok(list, ",") : NULL; t; t = strtok(NULL, ","))
		if (strcmp(t, tag) == 0)
			return true;
	return false;
}

static void
check(Oid classid, Oid objid, int sub)
{
	char	   *tag = label(classid, objid, sub);

	if (tag && (role_denies(GetSessionUserId(), tag) || role_denies(GetUserId(), tag)))
		ereport(ERROR, (errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
						errmsg("blocked by object policy")));
}

static void
check_columns(Oid relid, Bitmapset *cols)
{
	int			c = -1;

	while ((c = bms_next_member(cols, c)) >= 0)
	{
		int			att = c + FirstLowInvalidHeapAttributeNumber;

		if (att == 0)			/* whole row */
			for (int i = 1; get_attname(relid, i, true); i++)
				check(RelationRelationId, relid, i);
		else if (att > 0)
			check(RelationRelationId, relid, att);
	}
}

static void
check_relation(Oid relid)
{
	check(RelationRelationId, relid, 0);
	check(NamespaceRelationId, get_rel_namespace(relid), 0);
	if (get_rel_relispartition(relid))
	{
		ListCell   *lc;

		foreach(lc, get_partition_ancestors(relid))
			check(RelationRelationId, lfirst_oid(lc), 0);
	}
}

static bool
#if PG_VERSION_NUM >= 160000
perms(List *rtable, List *infos, bool abort)
#else
perms(List *infos, bool abort)
#endif
{
	ListCell   *lc;

	if (enabled)
		foreach(lc, infos)
		{
#if PG_VERSION_NUM >= 160000
			RTEPermissionInfo *r = lfirst_node(RTEPermissionInfo, lc);
#else
			RangeTblEntry *r = lfirst_node(RangeTblEntry, lc);

			if (r->rtekind != RTE_RELATION)
				continue;
#endif
			if (r->requiredPerms == 0)
				continue;
			check_relation(r->relid);
			check_columns(r->relid, r->selectedCols);
			check_columns(r->relid, r->insertedCols);
			check_columns(r->relid, r->updatedCols);
		}
#if PG_VERSION_NUM >= 160000
	return prev_perms ? prev_perms(rtable, infos, abort) : true;
#else
	return prev_perms ? prev_perms(infos, abort) : true;
#endif
}

static void
access_hook(ObjectAccessType t, Oid classid, Oid objid, int sub, void *arg)
{
	if (prev_access)
		prev_access(t, classid, objid, sub, arg);
	if (!enabled)
		return;
	if (t == OAT_FUNCTION_EXECUTE)
	{
		check(ProcedureRelationId, objid, 0);
		check(NamespaceRelationId, get_func_namespace(objid), 0);
	}
	else if ((t == OAT_TRUNCATE || t == OAT_DROP) && classid == RelationRelationId)
		check_relation(objid);
}

static void
start(QueryDesc *q, int flags)
{
	if (enabled && MyProcPort)
	{
		char	   *from = setting(GetSessionUserId(), "from=");

		if (from)
		{
			LOCAL_FCINFO(fcinfo, 0);
			Datum		client;
			bool		ok = false,
						local;

			/* NULL for a Unix socket; avoids libpq-be.h and its dependencies */
			InitFunctionCallInfoData(*fcinfo, NULL, 0, InvalidOid, NULL, NULL);
			client = inet_client_addr(fcinfo);
			local = fcinfo->isnull;

			for (char *t = strtok(from, ","); t && !ok; t = strtok(NULL, ","))
				if (strcmp(t, "local") == 0)
					ok = local;
				else if (!local)
					ok = DatumGetBool(DirectFunctionCall2(network_subeq,
														  client,
														  DirectFunctionCall1(inet_in, CStringGetDatum(t))));
			if (!ok)
				ereport(ERROR, (errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
								errmsg("blocked by client address")));
		}
	}
	if (prev_start)
		prev_start(q, flags);
	else
		standard_ExecutorStart(q, flags);
}

static void
relabel(const ObjectAddress *object, const char *seclabel)
{
	if (!superuser())
		ereport(ERROR, (errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
						errmsg("only superusers may set sql_firewall labels")));
}

void
_PG_init(void)
{
	DefineCustomBoolVariable("fwpolicy.enabled", "", NULL, &enabled, true,
							 PGC_SUSET, 0, NULL, NULL, NULL);
	register_label_provider("sql_firewall", relabel);
	prev_perms = ExecutorCheckPerms_hook;
	ExecutorCheckPerms_hook = perms;
	prev_access = object_access_hook;
	object_access_hook = access_hook;
	prev_start = ExecutorStart_hook;
	ExecutorStart_hook = start;
}
