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
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <limits.h>

#include "access/parallel.h"
#include "access/xact.h"
#include "access/xlog.h"
#include "commands/dbcommands.h"
#include "commands/extension.h"
#include "executor/executor.h"
#include "mb/pg_wchar.h"
#include "miscadmin.h"
#include "optimizer/planner.h"
#include "parser/scansup.h"
#include "storage/ipc.h"
#include "tcop/utility.h"
#include "utils/builtins.h"
#include "utils/guc.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/plancache.h"
#include "utils/varlena.h"

#include "sql_firewall.h"

PG_MODULE_MAGIC;

void		_PG_init(void);

bool		fw_log_decisions = false;
int			fw_mode = FW_MODE_DISABLED;
bool		fw_emergency_off = false;
int			fw_max_rules = 5000;
int			fw_query_size = 1024;
char	   *fw_sensitive_functions = NULL;
char	   *fw_database = NULL;
char	   *fw_rule_set = NULL;
bool		fw_internal = false;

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

/* A statement as it appears in a possibly multi-statement source string. */
typedef struct Statement
{
	const char *source;
	int			location;
	int			len;
	List	   *uses;			/* FwUse, when logged or learned */
} Statement;

/* What to remember about a statement once it has passed the other checks. */
typedef struct Record
{
	FwKey		key;
	char	   *query;			/* NULL if there is nothing to record */
	List	   *uses;			/* objects to learn */
} Record;

/* Copy one statement out of its source string. */
static char *
statement_text(const Statement *statement)
{
	const char *source = statement->source;
	int			len = statement->len;

	if (statement->location > 0)
		source += statement->location;
	if (statement->location < 0 || len <= 0)
		len = strlen(source);

	while (len > 0 && scanner_isspace(*source))
		source++, len--;
	while (len > 0 && (scanner_isspace(source[len - 1]) || source[len - 1] == ';'))
		len--;

	return pnstrdup(source, len);
}

/*
 * A session in a rule set shares its rules with every other one in it.  They
 * are kept under the set's name and no role, which no role can be named.
 */
static void
make_key(FwKey *key, FwKind kind, const uint8 *digest)
{
	bool		shared = fw_rule_set[0] != '\0';
	char	   *dbname = shared ? fw_rule_set :
		get_database_name(MyDatabaseId);

	if (dbname == NULL)
		ereport(ERROR,
				(errcode(ERRCODE_UNDEFINED_DATABASE),
				 errmsg("sql_firewall could not find the name of database %u",
						MyDatabaseId)));

	memset(key, 0, sizeof(*key));
	namestrcpy(&key->dbname, dbname);
	if (!shared)
		namestrcpy(&key->rolename, GetUserNameFromId(GetUserId(), false));
	key->kind = kind;
	memcpy(key->digest, digest, FW_DIGEST_LEN);
}

/*
 * Report something the firewall forbids: an error when enforcing, otherwise a
 * warning, counted either way.  The client learns only the message.
 */
void
fw_violation(const char *message, const char *detail_log)
{
	bool		permissive = (fw_mode == FW_MODE_PERMISSIVE);

	if (permissive)
		fw_count_warning();
	else
		fw_count_error();

	ereport(permissive ? WARNING : ERROR,
			(errcode(ERRCODE_S_R_E_PROHIBITED_SQL_STATEMENT_ATTEMPTED),
			 errmsg("%s", message),
			 errdetail_log("%s", detail_log)));
}

/*
 * A statement that has no rule: warn or fail, depending on the mode.  The
 * client learns nothing but that; the server log says the rest.
 */
static void
reject(const char *reason, FwKind kind, const FwKey *key, const char *text,
	   uint32 risks)
{
	char	   *rule = "";
	char	   *set = fw_rule_set[0] ?
		psprintf(", rule set \"%s\"", fw_rule_set) : "";

	if (key)
	{
		char		hex[FW_DIGEST_LEN * 2 + 1];

		for (int i = 0; i < FW_DIGEST_LEN; i++)
			sprintf(hex + i * 2, "%02x", key->digest[i]);
		rule = psprintf(". To allow it: SELECT sql_firewall_approve(%s, %s, '\\x%s') in database \"%s\"",
						quote_literal_cstr(NameStr(key->dbname)),
						quote_literal_cstr(NameStr(key->rolename)), hex,
						fw_database);
	}

	if (fw_risk_list(risks))
		rule = psprintf("%s. Risks: %s", rule, fw_risk_list(risks));

	fw_violation("Prohibited SQL statement",
				 psprintf("%s: role \"%s\" (%u), database \"%s\" (%u)%s, %s statement%s. Statement: %s",
						  reason, GetUserNameFromId(GetUserId(), false),
						  GetUserId(), get_database_name(MyDatabaseId),
						  MyDatabaseId, set,
						  kind == FW_KIND_UTILITY ? "utility" : "optimizable",
						  rule, fw_normalize(text)));
}

/*
 * sql_firewall.log_decisions: one line per check, to learn why a statement did
 * or didn't match a rule.  Constants are removed from the statement.
 */
static void
log_decision(const char *decision, FwKind kind, const uint8 *digest,
			 uint32 risks, const Statement *statement)
{
	char		hex[FW_DIGEST_LEN * 2 + 1] = "-";
	char	   *text;

	if (!fw_log_decisions)
		return;
	if (digest)
		for (int i = 0; i < FW_DIGEST_LEN; i++)
			sprintf(hex + i * 2, "%02x", digest[i]);
	text = pstrdup(fw_normalize(statement_text(statement)));
	for (char *p = text; *p; p++)
		if (*p == '\n' || *p == '\r')
			*p = ' ';

	ereport(LOG,
			(errmsg("sql_firewall decision: %s, %s%s%s, digest %s: %s",
					decision,
					kind == FW_KIND_UTILITY ? "utility" : "query",
					fw_rule_set[0] ? ", rule set " : "", fw_rule_set,
					hex, text),
			 fw_risk_list(risks) && statement->uses ?
			 errdetail("Risks: %s\nUses: %s", fw_risk_list(risks),
					   fw_uses_text(statement->uses)) :
			 fw_risk_list(risks) ?
			 errdetail("Risks: %s", fw_risk_list(risks)) :
			 statement->uses ?
			 errdetail("Uses: %s", fw_uses_text(statement->uses)) : 0,
			 errhidestmt(true),
			 errhidecontext(true)));
}

/*
 * Decide about a statement before it runs; digest is NULL if it has none.
 * The text is copied only if there is no rule.  In learning and permissive
 * mode *record says what to remember after PostgreSQL has accepted it.
 */
static void
check_statement(FwKind kind, const uint8 *digest, uint32 risks,
				const Statement *statement, Record *record)
{
	MemoryContext old;
	char	   *text;
	FwCheck		check;

	record->query = NULL;
	record->uses = NIL;

	if (digest == NULL)
	{
		log_decision("no fingerprint", kind, NULL, 0, statement);
		text = statement_text(statement);
		if (fw_mode == FW_MODE_LEARNING)
			ereport(WARNING,
					(errmsg("sql_firewall cannot learn this statement"),
					 errdetail("It could not be fingerprinted; the server log says why."),
					 errdetail_log("It could not be fingerprinted. Role \"%s\", database \"%s\". Statement: %s",
								   GetUserNameFromId(GetUserId(), false),
								   get_database_name(MyDatabaseId),
								   fw_normalize(text))));
		else
			reject("statement has no fingerprint", kind, NULL, text, 0);
		return;
	}

	make_key(&record->key, kind, digest);
	/* learned whether or not the statement has or gets a rule */
	if (fw_mode == FW_MODE_LEARNING)
		record->uses = statement->uses;
	check = fw_store_check(&record->key);
	if (check == FW_ALLOWED)
	{
		log_decision("allowed", kind, digest, risks, statement);
		return;
	}
	log_decision(check == FW_NOT_LOADED ? "rules not loaded" : "no rule", kind,
				 digest, risks, statement);

	text = statement_text(statement);

	/* without the rules, don't claim that there is none for this statement */
	if (check == FW_NOT_LOADED && fw_mode != FW_MODE_LEARNING)
	{
		fw_violation("SQL firewall rules are not loaded",
					 psprintf("The rules in database \"%s\" are not loaded or not current. Statement: %s",
							  fw_database, fw_normalize(text)));
		return;
	}

	/* an enforced rejection never gets further, so note it now */
	if (fw_mode == FW_MODE_ENFORCING)
		fw_store_add_pending(&record->key, fw_normalize(text),
							 GetDatabaseEncoding());
	if (fw_mode != FW_MODE_LEARNING)
		reject("no matching rule", kind, &record->key, text, risks);

	/* this has to outlive the statement's own transaction, for VACUUM */
	old = MemoryContextSwitchTo(PortalContext ? PortalContext :
								CurrentMemoryContext);
	record->query = pstrdup(fw_normalize(text));
	MemoryContextSwitchTo(old);
}

/* Runs after the statement got through; needs no catalog access. */
static void
remember(const Record *record)
{
	ListCell   *lc;

	foreach(lc, record->uses)
	{
		const FwUse *use = lfirst(lc);
		FwObjectKey key;

		/* a standby can't write */
		if (RecoveryInProgress())
			break;
		fw_object_key(&key, &record->key, use->action, use->name);
		if (!fw_store_learn_object(&key, use->name) &&
			fw_store_full_warning_due())
			ereport(WARNING,
					(errmsg("sql_firewall cannot know more than %d tables and functions",
							FW_MAX_OBJECTS)));
	}

	if (record->query == NULL)
		return;

	/* a standby can't write rules */
	if (fw_mode != FW_MODE_LEARNING || RecoveryInProgress())
		fw_store_add_pending(&record->key, record->query,
							 GetDatabaseEncoding());
	else if (!fw_store_learn(&record->key, record->query,
							 GetDatabaseEncoding()) &&
			 fw_store_full_warning_due())
		ereport(WARNING,
				(errmsg("sql_firewall cannot learn more than %d rules",
						fw_max_rules),
				 errdetail_log("Not learned for role \"%s\", database \"%s\": %s",
							   GetUserNameFromId(GetUserId(), false),
							   get_database_name(MyDatabaseId), record->query),
				 errhint("Raise sql_firewall.max and restart, or delete unused rules.")));
}

static bool
is_active(void)
{
	return fw_mode != FW_MODE_DISABLED && !fw_emergency_off && !creating_extension && !fw_internal &&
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
	uint32		risks = 0;
	List	   *functions = NIL;
	PlannedStmt *result;

	/* before planning, which scribbles on the query */
	if (is_active())
		fingerprinted = fw_fingerprint_query(parse, digest, &risks, &functions);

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
		fw_plan_attach(result, digest, risks, functions);
	return result;
}

static void
check_query(QueryDesc *queryDesc, Record *record)
{
	PlannedStmt *pstmt = queryDesc->plannedstmt;
	uint8		digest[FW_DIGEST_LEN];
	Statement	statement = {queryDesc->sourceText, pstmt->stmt_location,
	pstmt->stmt_len};

	uint32		risks;
	List	   *functions;
	bool		known = fw_plan_fetch(pstmt, digest, &risks, &functions);

	if (fw_log_decisions || fw_mode == FW_MODE_LEARNING)
	{
		/* has to outlive the statement's own transaction, like the query */
		MemoryContext old = MemoryContextSwitchTo(PortalContext ? PortalContext :
												  CurrentMemoryContext);

		statement.uses = fw_collect_uses(pstmt, functions);
		MemoryContextSwitchTo(old);
	}

	check_statement(FW_KIND_QUERY, known ? digest : NULL, risks, &statement,
					record);
}

static void
fw_ExecutorStart(QueryDesc *queryDesc, int eflags)
{
	Record		record = {0};

	/*
	 * Parallel workers run a plan the leader already checked.  EXPLAIN without
	 * ANALYZE executes nothing and was checked as a utility statement.
	 */
	if (is_active() && !(eflags & EXEC_FLAG_EXPLAIN_ONLY))
		check_query(queryDesc, &record);

	if (prev_ExecutorStart)
		prev_ExecutorStart(queryDesc, eflags);
	else
		standard_ExecutorStart(queryDesc, eflags);

	/* permissions have been checked by now */
	remember(&record);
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
	Record		record = {0};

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
		Statement	statement = {queryString, pstmt->stmt_location,
		pstmt->stmt_len};
		uint8		digest[FW_DIGEST_LEN];
		uint32		risks;
		bool		known = fw_fingerprint_utility(parsetree,
												   statement_text(&statement),
												   digest, &risks);

		check_statement(FW_KIND_UTILITY, known ? digest : NULL, risks,
						&statement, &record);
	}

	if (prev_ProcessUtility)
		prev_ProcessUtility(pstmt, queryString, readOnlyTree, context,
							params, queryEnv, dest, qc);
	else
		standard_ProcessUtility(pstmt, queryString, readOnlyTree, context,
								params, queryEnv, dest, qc);

	remember(&record);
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

/* Plans made while off carry no digest, so plan again. */
static void
assign_emergency_off(bool newval, void *extra)
{
	if (newval != fw_emergency_off)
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
	if (!ok)
		GUC_check_errdetail("Expected a comma-separated list of function names.");
	return ok;
}

/* The name has to fit where a database name goes in a rule. */
static bool
check_rule_set(char **newval, void **extra, GucSource source)
{
	if (strlen(*newval) >= NAMEDATALEN)
	{
		GUC_check_errdetail("A rule set name is at most %d bytes long.",
							NAMEDATALEN - 1);
		return false;
	}
	return true;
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

	DefineCustomBoolVariable("sql_firewall.log_decisions",
							 "Logs every check, with the statement's digest.",
							 NULL, &fw_log_decisions, false,
							 PGC_SUSET, 0, NULL, NULL, NULL);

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
							 PGC_SUSET, 0, NULL, assign_mode, NULL);

	/* from the configuration file only, so no role setting can override it */
	DefineCustomBoolVariable("sql_firewall.emergency_off",
							 "Stops all checking, whatever the mode of a role or session.",
							 NULL, &fw_emergency_off, false,
							 PGC_SIGHUP, 0, NULL, assign_emergency_off, NULL);
	DefineCustomStringVariable("sql_firewall.sensitive_functions",
							   "Statements calling these functions are matched with their constants.",
							   NULL, &fw_sensitive_functions,
							   DEFAULT_SENSITIVE_FUNCTIONS,
							   PGC_SIGHUP, GUC_LIST_INPUT,
							   check_sensitive_functions,
							   assign_sensitive_functions, NULL);

	DefineCustomStringVariable("sql_firewall.rule_set",
							   "Sets the shared rule set of a role or database.",
							   "Empty, each database and role has rules of its own.",
							   &fw_rule_set, "",
							   PGC_SUSET, 0, check_rule_set, NULL, NULL);

	DefineCustomStringVariable("sql_firewall.database",
							   "Sets the database that holds the rules.",
							   NULL, &fw_database, "postgres",
							   PGC_POSTMASTER, 0, NULL, NULL, NULL);

	fw_deny_init();
	fw_workers_init();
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
