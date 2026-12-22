/*-------------------------------------------------------------------------
 *
 * sql_firewall.c
 *		Module setup, hooks and the allow/block decision.
 *
 * Statements are checked before they run: optimizable statements in
 * ExecutorStart, utility statements in ProcessUtility.
 *
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <limits.h>

#include "access/parallel.h"
#include "access/xact.h"
#include "commands/extension.h"
#include "common/hashfn.h"
#include "executor/executor.h"
#include "mb/pg_wchar.h"
#include "miscadmin.h"
#include "parser/scansup.h"
#include "storage/ipc.h"
#include "tcop/utility.h"
#include "utils/guc.h"
#if PG_VERSION_NUM >= 160000
#include "nodes/queryjumble.h"
#else
#include "utils/queryjumble.h"
#endif

#include "sql_firewall.h"

PG_MODULE_MAGIC;

void		_PG_init(void);

int			fw_mode = FW_MODE_DISABLED;
int			fw_max_rules = 5000;
int			fw_query_size = 1024;

static const struct config_enum_entry mode_options[] = {
	{"disabled", FW_MODE_DISABLED, false},
	{"learning", FW_MODE_LEARNING, false},
	{"permissive", FW_MODE_PERMISSIVE, false},
	{"enforcing", FW_MODE_ENFORCING, false},
	{NULL, 0, false}
};

/* Depth of ExecutorRun, ExecutorFinish and ProcessUtility calls */
static int	nested_level = 0;

static shmem_request_hook_type prev_shmem_request_hook = NULL;
static shmem_startup_hook_type prev_shmem_startup_hook = NULL;
static ExecutorStart_hook_type prev_ExecutorStart = NULL;
static ExecutorRun_hook_type prev_ExecutorRun = NULL;
static ExecutorFinish_hook_type prev_ExecutorFinish = NULL;
static ProcessUtility_hook_type prev_ProcessUtility = NULL;

/*
 * A statement that has no rule: warn or fail, depending on the mode.
 */
static void
reject(const FwKey *key, const char *reason, const char *statement)
{
	bool		enforcing = (fw_mode == FW_MODE_ENFORCING);

	if (enforcing)
		fw_count_error();
	else
		fw_count_warning();

	ereport(enforcing ? ERROR : WARNING,
			(errcode(ERRCODE_S_R_E_PROHIBITED_SQL_STATEMENT_ATTEMPTED),
			 errmsg("Prohibited SQL statement"),
			 errdetail_log("%s: user %u, database %u, query ID " INT64_FORMAT
						   ": %s",
						   reason, key->userid, key->dbid,
						   (int64) key->queryid, fw_normalize(statement))));
}

/* Copy one statement out of a possibly multi-statement source string. */
static char *
statement_text(const char *source, int location, int len)
{
	if (location > 0)
		source += location;
	if (location < 0 || len <= 0)
		len = strlen(source);

	while (len > 0 && scanner_isspace(*source))
		source++, len--;
	while (len > 0 && (scanner_isspace(source[len - 1]) || source[len - 1] == ';'))
		len--;

	return pnstrdup(source, len);
}

static void
check_statement(const FwKey *key, const char *statement)
{
	if (fw_store_touch(key))
		return;

	if (fw_mode == FW_MODE_LEARNING)
	{
		if (!fw_store_add(key, fw_normalize(statement),
						  GetDatabaseEncoding(), 1))
			ereport(WARNING,
					(errmsg("Number of queries exceeded the <sql_firewall.max> limit.")));
	}
	else
		reject(key, "no matching rule", statement);
}

/*
 * From PostgreSQL 18 the core query ID identifies a table only by the name or
 * alias used in the query, so add the OIDs of the relations it reads or
 * writes.  permInfos lists those, without partitions or inheritance children.
 */
static uint64
relation_hash(const PlannedStmt *pstmt)
{
#if PG_VERSION_NUM >= 160000
	int			n = 0;
	Oid		   *relids;
	ListCell   *lc;

	if (pstmt->permInfos == NIL)
		return 0;

	relids = palloc(list_length(pstmt->permInfos) * sizeof(Oid));
	foreach(lc, pstmt->permInfos)
		relids[n++] = lfirst_node(RTEPermissionInfo, lc)->relid;

	return hash_bytes_extended((const unsigned char *) relids,
							   n * sizeof(Oid), 0);
#else
	return 0;					/* the core query ID already covers this */
#endif
}

static void
check_query(QueryDesc *queryDesc)
{
	PlannedStmt *pstmt = queryDesc->plannedstmt;
	char	   *statement;
	FwKey		key;

	statement = statement_text(queryDesc->sourceText, pstmt->stmt_location,
							   pstmt->stmt_len);
	fw_key_init(&key, GetUserId(), MyDatabaseId, (uint64) pstmt->queryId,
				relation_hash(pstmt), false);

	/* Without query IDs nothing can be matched, so fail closed. */
	if (!IsQueryIdEnabled())
	{
		if (fw_mode != FW_MODE_LEARNING)
			reject(&key, "compute_query_id is off", statement);
		else
			ereport(WARNING,
					(errmsg("sql_firewall cannot learn while compute_query_id is off")));
		return;
	}

	if (pstmt->queryId == 0)
	{
		/*
		 * Queries stored already parsed never get an ID: the body of a
		 * BEGIN ATOMIC function, or the query of CREATE TABLE AS.  They are
		 * covered by the checked statement that runs them.
		 */
		if (nested_level == 0 && fw_mode != FW_MODE_LEARNING)
			reject(&key, "statement has no query ID", statement);
		return;
	}

	check_statement(&key, statement);
}

static void
fw_ExecutorStart(QueryDesc *queryDesc, int eflags)
{
	/*
	 * Parallel workers run a plan the leader already checked.  EXPLAIN without
	 * ANALYZE executes nothing and was checked as a utility statement.
	 */
	if (fw_mode != FW_MODE_DISABLED && !IsParallelWorker() &&
		!creating_extension && !(eflags & EXEC_FLAG_EXPLAIN_ONLY))
		check_query(queryDesc);

	if (prev_ExecutorStart)
		prev_ExecutorStart(queryDesc, eflags);
	else
		standard_ExecutorStart(queryDesc, eflags);
}

static void
#if PG_VERSION_NUM >= 180000
fw_ExecutorRun(QueryDesc *queryDesc, ScanDirection direction, uint64 count)
#else
fw_ExecutorRun(QueryDesc *queryDesc, ScanDirection direction, uint64 count,
			   bool execute_once)
#endif
{
	nested_level++;
	PG_TRY();
	{
#if PG_VERSION_NUM >= 180000
		if (prev_ExecutorRun)
			prev_ExecutorRun(queryDesc, direction, count);
		else
			standard_ExecutorRun(queryDesc, direction, count);
#else
		if (prev_ExecutorRun)
			prev_ExecutorRun(queryDesc, direction, count, execute_once);
		else
			standard_ExecutorRun(queryDesc, direction, count, execute_once);
#endif
	}
	PG_FINALLY();
	{
		nested_level--;
	}
	PG_END_TRY();
}

static void
fw_ExecutorFinish(QueryDesc *queryDesc)
{
	nested_level++;
	PG_TRY();
	{
		if (prev_ExecutorFinish)
			prev_ExecutorFinish(queryDesc);
		else
			standard_ExecutorFinish(queryDesc);
	}
	PG_FINALLY();
	{
		nested_level--;
	}
	PG_END_TRY();
}

/*
 * EXECUTE is checked when the prepared plan starts, but its arguments are
 * evaluated before that.  Only arguments that run no code need no rule.
 */
static bool
has_only_plain_arguments(ExecuteStmt *stmt)
{
	ListCell   *lc;

	foreach(lc, stmt->params)
	{
		if (!IsA(lfirst(lc), A_Const) && !IsA(lfirst(lc), ParamRef))
			return false;
	}
	return true;
}

static void
fw_ProcessUtility(PlannedStmt *pstmt, const char *queryString,
				  bool readOnlyTree, ProcessUtilityContext context,
				  ParamListInfo params, QueryEnvironment *queryEnv,
				  DestReceiver *dest, QueryCompletion *qc)
{
	Node	   *parsetree = pstmt->utilityStmt;

	/*
	 * The prepared plan is checked when it starts, so PREPARE, DEALLOCATE and
	 * a plain EXECUTE need no rule.  Subcommands are part of a statement that
	 * was already checked.
	 */
	if (fw_mode != FW_MODE_DISABLED && !creating_extension &&
		context != PROCESS_UTILITY_SUBCOMMAND &&
		!(IsA(parsetree, ExecuteStmt) &&
		  has_only_plain_arguments((ExecuteStmt *) parsetree)) &&
		!IsA(parsetree, PrepareStmt) &&
		!IsA(parsetree, DeallocateStmt))
	{
		char	   *statement = statement_text(queryString,
											   pstmt->stmt_location,
											   pstmt->stmt_len);
		FwKey		key;

		fw_key_init(&key, GetUserId(), MyDatabaseId,
					hash_bytes_extended((const unsigned char *) statement,
										strlen(statement), 0),
					0, true);
		check_statement(&key, statement);
	}

	nested_level++;
	PG_TRY();
	{
		if (prev_ProcessUtility)
			prev_ProcessUtility(pstmt, queryString, readOnlyTree, context,
								params, queryEnv, dest, qc);
		else
			standard_ProcessUtility(pstmt, queryString, readOnlyTree, context,
									params, queryEnv, dest, qc);
	}
	PG_FINALLY();
	{
		nested_level--;
	}
	PG_END_TRY();
}

static void
fw_shmem_request(void)
{
	if (prev_shmem_request_hook)
		prev_shmem_request_hook();
	fw_store_shmem_request();
}

static void
fw_shmem_startup(void)
{
	if (prev_shmem_startup_hook)
		prev_shmem_startup_hook();
	fw_store_shmem_startup();
}

void
_PG_init(void)
{
	/*
	 * Shared memory requires shared_preload_libraries.  Without it, stay
	 * inactive; the SQL functions report an error.
	 */
	if (!process_shared_preload_libraries_in_progress)
		return;

	DefineCustomIntVariable("sql_firewall.max",
							"Sets the maximum number of rules.",
							NULL, &fw_max_rules,
							5000, 100, INT_MAX / 2,
							PGC_POSTMASTER, 0, NULL, NULL, NULL);
	DefineCustomIntVariable("sql_firewall.query_size",
							"Sets the number of bytes of query text kept per rule.",
							NULL, &fw_query_size,
							1024, 100, 1024 * 1024,
							PGC_POSTMASTER, GUC_UNIT_BYTE, NULL, NULL, NULL);
	DefineCustomEnumVariable("sql_firewall.firewall",
							 "Sets the SQL firewall mode.",
							 NULL, &fw_mode,
							 FW_MODE_DISABLED, mode_options,
							 PGC_SIGHUP, 0, NULL, NULL, NULL);
	MarkGUCPrefixReserved("sql_firewall");

	EnableQueryId();

	prev_shmem_request_hook = shmem_request_hook;
	shmem_request_hook = fw_shmem_request;
	prev_shmem_startup_hook = shmem_startup_hook;
	shmem_startup_hook = fw_shmem_startup;
	prev_ExecutorStart = ExecutorStart_hook;
	ExecutorStart_hook = fw_ExecutorStart;
	prev_ExecutorRun = ExecutorRun_hook;
	ExecutorRun_hook = fw_ExecutorRun;
	prev_ExecutorFinish = ExecutorFinish_hook;
	ExecutorFinish_hook = fw_ExecutorFinish;
	prev_ProcessUtility = ProcessUtility_hook;
	ProcessUtility_hook = fw_ProcessUtility;
}
