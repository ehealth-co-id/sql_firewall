#include "postgres.h"
#include "access/parallel.h"
#include "common/cryptohash.h"
#include "common/sha2.h"
#include "executor/executor.h"
#include "fmgr.h"
#include "nodes/plannodes.h"
#include "optimizer/planner.h"
#include "utils/guc.h"
#include "utils/plancache.h"
#if PG_VERSION_NUM >= 190000
#include "nodes/makefuncs.h"
#include "nodes/value.h"
#endif
PG_MODULE_MAGIC;
void _PG_init(void);
#define TAG (-0x4657)
static bool on = false, reset = true;
static planner_hook_type prev_planner;
static ExecutorStart_hook_type prev_start;

static void
attach(PlannedStmt *p, const uint8 *d)
{
#if PG_VERSION_NUM >= 190000
	StringInfoData s;
	initStringInfo(&s);
	for (int i = 0; i < 32; i++) appendStringInfo(&s, "%02x", d[i]);
	p->extension_state = lappend(p->extension_state,
		makeDefElem("sql_firewall", (Node *) makeString(s.data), -1));
#else
	for (int i = 0; i < 8; i++)
	{
		PlanInvalItem *it = makeNode(PlanInvalItem);
		it->cacheId = TAG;
		memcpy(&it->hashValue, d + i * 4, 4);
		p->invalItems = lappend(p->invalItems, it);
	}
#endif
}
static bool
fetch(PlannedStmt *p, char *out)
{
	ListCell *lc; int n = 0;
#if PG_VERSION_NUM >= 190000
	foreach(lc, p->extension_state)
	{
		DefElem *e = (DefElem *) lfirst(lc);
		if (IsA(e, DefElem) && strcmp(e->defname, "sql_firewall") == 0)
		{ strlcpy(out, strVal(e->arg), 65); n = 8; }
	}
#else
	foreach(lc, p->invalItems)
	{
		PlanInvalItem *it = lfirst_node(PlanInvalItem, lc);
		if (it->cacheId == TAG)
		{
			uint8 b[4]; memcpy(b, &it->hashValue, 4);
			sprintf(out + n * 8, "%02x%02x%02x%02x", b[0], b[1], b[2], b[3]);
			n++;
		}
	}
#endif
	return n == 8;
}
static PlannedStmt *
#if PG_VERSION_NUM >= 190000
hook(Query *q, const char *s, int c, ParamListInfo b, ExplainState *es)
#else
hook(Query *q, const char *s, int c, ParamListInfo b)
#endif
{
	uint8 d[32]; PlannedStmt *p; bool active = on;
	if (active)
	{
		char *t = nodeToString(q);
		pg_cryptohash_ctx *h = pg_cryptohash_create(PG_SHA256);
		if (pg_cryptohash_init(h) < 0 || pg_cryptohash_update(h, (uint8 *) t, strlen(t)) < 0 ||
			pg_cryptohash_final(h, d, 32) < 0) elog(ERROR, "hash");
		pg_cryptohash_free(h);
		elog(NOTICE, "PLAN  qid=%s", q->queryId ? "set" : "0");
	}
#if PG_VERSION_NUM >= 190000
	p = prev_planner ? prev_planner(q, s, c, b, es) : standard_planner(q, s, c, b, es);
#else
	p = prev_planner ? prev_planner(q, s, c, b) : standard_planner(q, s, c, b);
#endif
	if (active) attach(p, d);
	return p;
}
static void
start(QueryDesc *q, int f)
{
	char h[65];
	if (on && !IsParallelWorker())
		elog(NOTICE, "START marker=%.8s", fetch(q->plannedstmt, h) ? h : "MISSING");
	if (prev_start) prev_start(q, f); else standard_ExecutorStart(q, f);
}
static void
assign_on(bool v, void *extra) { if (reset && v != on) ResetPlanCache(); }
void
_PG_init(void)
{
	DefineCustomBoolVariable("fwproto.reset", "", NULL, &reset, true, PGC_USERSET, 0, NULL, NULL, NULL);
	DefineCustomBoolVariable("fwproto.active", "", NULL, &on, false, PGC_USERSET, 0, NULL, assign_on, NULL);
	prev_planner = planner_hook; planner_hook = hook;
	prev_start = ExecutorStart_hook; ExecutorStart_hook = start;
}
