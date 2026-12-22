/*-------------------------------------------------------------------------
 *
 * sql_firewall.c
 *		Module setup, hooks and the allow/block decision.
 *
 * Statements are checked before they run: optimizable statements in
 * ExecutorStart, utility statements in ProcessUtility.  An optimizable
 * statement is fingerprinted when it is planned, and the plan carries the
 * digest to ExecutorStart.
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
#include "executor/executor.h"
#include "mb/pg_wchar.h"
#include "miscadmin.h"
#include "optimizer/planner.h"
#include "parser/scansup.h"
#include "storage/ipc.h"
#include "tcop/utility.h"
#include "utils/guc.h"
#include "utils/plancache.h"
#include "utils/varlena.h"

#include "sql_firewall.h"

PG_MODULE_MAGIC;

void		_PG_init(void);

int			fw_mode = FW_MODE_DISABLED;
int			fw_max_rules = 5000;
int			fw_query_size = 1024;
char	   *fw_sensitive_functions = NULL;

#define DEFAULT_SENSITIVE_FUNCTIONS \
	"pg_read_file,pg_read_binary_file,pg_stat_file,pg_ls_dir,lo_import," \
	"lo_export,set_config,current_setting,pg_terminate_backend," \
	"pg_cancel_backend,dblink,dblink_exec,dblink_connect"

static const struct config_enum_entry mode_options[] = {
	{"disabled", FW_MODE_DISABLED, false},
	{"learning", FW_MODE_LEARNING, false},
	{"permissive", FW_MODE_PERMISSIVE, false},
	{"enforcing", FW_MODE_ENFORCING, false},
	{NULL, 0, false}
};

static shmem_request_hook_type prev_shmem_request_hook = NULL;
static shmem_startup_hook_type prev_shmem_startup_hook = NULL;
static planner_hook_type prev_planner = NULL;
static ExecutorStart_hook_type prev_ExecutorStart = NULL;
static ProcessUtility_hook_type prev_ProcessUtility = NULL;

/*
 * A statement that has no rule: warn or fail, depending on the mode.
 */
static void
reject(const char *reason, const char *statement)
{
	bool		enforcing = (fw_mode == FW_MODE_ENFORCING);

	if (enforcing)
		fw_count_error();
	else
		fw_count_warning();

	ereport(enforcing ? ERROR : WARNING,
			(errcode(ERRCODE_S_R_E_PROHIBITED_SQL_STATEMENT_ATTEMPTED),
			 errmsg("Prohibited SQL statement"),
			 errdetail_log("%s: user %u, database %u: %s",
						   reason, GetUserId(), MyDatabaseId,
						   fw_normalize(statement))));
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

/* Allow, learn or reject a statement; digest is NULL if it has none. */
static void
check_statement(FwKind kind, const uint8 *digest, const char *statement)
{
	FwKey		key;

	if (digest == NULL)
	{
		if (fw_mode == FW_MODE_LEARNING)
			ereport(WARNING,
					(errmsg("sql_firewall cannot learn this statement")));
		else
			reject("statement has no fingerprint", statement);
		return;
	}

	fw_key_init(&key, GetUserId(), MyDatabaseId, kind, digest);
	if (fw_store_touch(&key))
		return;

	if (fw_mode == FW_MODE_LEARNING)
	{
		if (!fw_store_add(&key, fw_normalize(statement),
						  GetDatabaseEncoding(), 1))
			ereport(WARNING,
					(errmsg("Number of queries exceeded the <sql_firewall.max> limit.")));
	}
	else
		reject("no matching rule", statement);
}

static bool
is_active(void)
{
	return fw_mode != FW_MODE_DISABLED && !creating_extension &&
		!IsParallelWorker();
}

static PlannedStmt *
#if PG_VERSION_NUM >= 190000
fw_planner(Query *parse, const char *query_string, int cursorOptions,
		   ParamListInfo boundParams, ExplainState *es)
#else
fw_planner(Query *parse, const char *query_string, int cursorOptions,
		   ParamListInfo boundParams)
#endif
{
	uint8		digest[FW_DIGEST_LEN];
	bool		fingerprinted = false;
	PlannedStmt *result;

	/* before planning, which scribbles on the query */
	if (is_active())
		fingerprinted = fw_fingerprint_query(parse, digest);

#if PG_VERSION_NUM >= 190000
	if (prev_planner)
		result = prev_planner(parse, query_string, cursorOptions, boundParams,
							  es);
	else
		result = standard_planner(parse, query_string, cursorOptions,
								  boundParams, es);
#else
	if (prev_planner)
		result = prev_planner(parse, query_string, cursorOptions, boundParams);
	else
		result = standard_planner(parse, query_string, cursorOptions,
								  boundParams);
#endif

	if (fingerprinted)
		fw_plan_attach(result, digest);
	return result;
}

static void
check_query(QueryDesc *queryDesc)
{
	PlannedStmt *pstmt = queryDesc->plannedstmt;
	uint8		digest[FW_DIGEST_LEN];

	check_statement(FW_KIND_QUERY,
					fw_plan_fetch(pstmt, digest) ? digest : NULL,
					statement_text(queryDesc->sourceText, pstmt->stmt_location,
								   pstmt->stmt_len));
}

static void
fw_ExecutorStart(QueryDesc *queryDesc, int eflags)
{
	/*
	 * Parallel workers run a plan the leader already checked.  EXPLAIN without
	 * ANALYZE executes nothing and was checked as a utility statement.
	 */
	if (is_active() && !(eflags & EXEC_FLAG_EXPLAIN_ONLY))
		check_query(queryDesc);

	if (prev_ExecutorStart)
		prev_ExecutorStart(queryDesc, eflags);
	else
		standard_ExecutorStart(queryDesc, eflags);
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
	 * was already checked.  In an aborted transaction only statements that
	 * end it can run, and the catalogs can't be read.
	 */
	if (is_active() &&
		context != PROCESS_UTILITY_SUBCOMMAND &&
		!IsAbortedTransactionBlockState() &&
		!(IsA(parsetree, ExecuteStmt) &&
		  has_only_plain_arguments((ExecuteStmt *) parsetree)) &&
		!IsA(parsetree, PrepareStmt) &&
		!IsA(parsetree, DeallocateStmt))
	{
		char	   *statement = statement_text(queryString,
											   pstmt->stmt_location,
											   pstmt->stmt_len);
		uint8		digest[FW_DIGEST_LEN];
		bool		known = fw_fingerprint_utility(parsetree, statement, digest);

		check_statement(FW_KIND_UTILITY, known ? digest : NULL, statement);
	}

	if (prev_ProcessUtility)
		prev_ProcessUtility(pstmt, queryString, readOnlyTree, context,
							params, queryEnv, dest, qc);
	else
		standard_ProcessUtility(pstmt, queryString, readOnlyTree, context,
								params, queryEnv, dest, qc);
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

/*
 * Plans made while disabled carry no digest, and the sensitive functions change
 * what a digest is.  Plan again after either setting changes.
 */
static void
assign_mode(int newval, void *extra)
{
	if (newval != fw_mode)
		ResetPlanCache();
}

static void
assign_sensitive_functions(const char *newval, void *extra)
{
	if (fw_sensitive_functions && strcmp(newval, fw_sensitive_functions) != 0)
		ResetPlanCache();
}

static bool
check_sensitive_functions(char **newval, void **extra, GucSource source)
{
	char	   *names = pstrdup(*newval);
	List	   *list;
	bool		ok = SplitIdentifierString(names, ',', &list);

	pfree(names);
	return ok;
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
							 PGC_SIGHUP, 0, NULL, assign_mode, NULL);
	DefineCustomStringVariable("sql_firewall.sensitive_functions",
							   "Statements calling these functions are matched with their constants.",
							   NULL, &fw_sensitive_functions,
							   DEFAULT_SENSITIVE_FUNCTIONS,
							   PGC_SIGHUP, GUC_LIST_INPUT,
							   check_sensitive_functions,
							   assign_sensitive_functions, NULL);
	MarkGUCPrefixReserved("sql_firewall");

	prev_shmem_request_hook = shmem_request_hook;
	shmem_request_hook = fw_shmem_request;
	prev_shmem_startup_hook = shmem_startup_hook;
	shmem_startup_hook = fw_shmem_startup;
	prev_planner = planner_hook;
	planner_hook = fw_planner;
	prev_ExecutorStart = ExecutorStart_hook;
	ExecutorStart_hook = fw_ExecutorStart;
	prev_ProcessUtility = ProcessUtility_hook;
	ProcessUtility_hook = fw_ProcessUtility;
}
