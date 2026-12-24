/*-------------------------------------------------------------------------
 *
 * sql_firewall.h
 *		Declarations shared by the sql_firewall modules.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#ifndef SQL_FIREWALL_H
#define SQL_FIREWALL_H

#include "postgres.h"

#include "lib/stringinfo.h"
#include "nodes/parsenodes.h"
#include "nodes/plannodes.h"
#include "datatype/timestamp.h"
#include "port/atomics.h"
#include "storage/lwlock.h"

#define FW_DIGEST_LEN	32		/* SHA-256 */

/* Change this whenever fingerprint.c encodes the same statement differently. */
#define FW_ENCODING_VERSION	3

/* observed and pending statements kept in shared memory, and in the table */
#define FW_MAX_SEEN		1000
#define FW_MAX_SEEN_ROWS 10000
/* refused statements have room of their own, beside sql_firewall.max */
#define FW_MAX_REFUSED	1000
/* bytes kept of what one of them uses; what does not fit is left out */
#define FW_USES_LEN		1024
#define FW_MAX_ROLES	3
#define FW_MAX_OBJECTS	20000	/* known tables and functions */
#define FW_MAX_COLUMNS	30000	/* known columns of them, per action */
/* a quoted, qualified name in UTF-8 */
#define FW_OBJECT_NAME_LEN	264
/* block if the rules were last known to be current longer ago than this (ms) */
#define FW_MAX_STALE	10000

/*
 * A SELECT, UPDATE or DELETE taken apart, to form templates from later: the
 * statement without its outermost WHERE, and each operand of that WHERE's AND.
 * One with more operands than this is not split.
 */
#define FW_MAX_FILTERS	16

typedef struct FwSplit
{
	bool		split;
	uint8		nfilters;
	uint8		base[FW_DIGEST_LEN];
	uint8		filters[FW_MAX_FILTERS][FW_DIGEST_LEN];	/* sorted */
} FwSplit;

/*
 * Digests of other statements whose approved rules may allow this one, from
 * the rules module.
 */

typedef enum FwMode
{
	FW_MODE_DISABLED,
	FW_MODE_LEARNING,
	FW_MODE_PERMISSIVE,
	FW_MODE_GUARD,
	FW_MODE_ENFORCING
} FwMode;

/* Flags of statements that deserve a second look */
/* found when a statement without a rule runs */
#define FW_RISK_COMMENT				0x40
#define FW_RISK_UNKNOWN_TABLE		0x80
#define FW_RISK_UNKNOWN_FUNCTION	0x100
#define FW_RISK_UNKNOWN_UTILITY		0x200
#define FW_RISK_UNKNOWN_COLUMN		0x2000
/* guard_checks names a check that this session doesn't have */
#define FW_RISK_UNRESOLVED			0x4000
/* found by the rules module when it is planned, and carried on the plan */
#define FW_MODULE_CHECKS			14
#define FW_MODULE_CHECK(i)			((uint32) 1 << (16 + (i)))	/* i: its slot */
#define FW_RISK_BITS				30	/* of all of the above */

/*
 * What a statement does that keeps it from being listed for approval.  Not
 * checks: they are carried and stored with them, but never reported.
 */
#define FW_TRAIT_LOCKS				0x400	/* FOR UPDATE, FOR SHARE */
#define FW_TRAIT_WRITING_CTE		0x800
#define FW_TRAIT_VOLATILE			0x1000	/* calls a volatile function */
#define FW_TRAIT_UNASSESSED			0x1		/* there was no rules module */
#define FW_TRAITS					0x1C01

/* counted apart, per database, role and check; 0 is a statement without rule */
#define FW_MAX_COUNTS	10000

typedef enum FwKind
{
	FW_KIND_QUERY,
	FW_KIND_UTILITY,
	FW_KIND_PARENT				/* a base and filters that a person approved */
} FwKind;

/*
 * Identity of a rule.  The struct is hashed as raw bytes, so initialize it
 * with memset.  Names rather than OIDs, so that rules survive a restore.
 */
typedef struct FwKey
{
	NameData	dbname;
	NameData	rolename;
	uint32		kind;
	uint8		digest[FW_DIGEST_LEN];
} FwKey;

typedef enum FwStatus
{
	FW_OBSERVED,				/* ran without a rule */
	FW_PENDING,					/* rejected, waiting for a person */
	FW_LEARNED,					/* to be saved to the table as approved */
	FW_APPROVED,				/* approved in the table */
	FW_REFUSED					/* refused in the table */
} FwStatus;

typedef struct FwEntry
{
	FwKey		key;			/* must be first */
	FwStatus	status;
	bool		saved;			/* learned, and already inserted */
	bool		seen;			/* used by fw_store_load() */
	bool		has_tree;		/* its row has one, which may be empty */
	pg_atomic_uint64 calls;
	uint32		checks;			/* FW_RISK_*, of a learned rule */
	FwSplit		split;			/* of a learned or loaded rule */
	int32		day;			/* approved, in days since 2000 */
	int			encoding;		/* encoding of query[] */
	char		query[FLEXIBLE_ARRAY_MEMBER];	/* for display only */
} FwEntry;

/*
 * A statement without a rule: observed or pending.  Never allows anything.
 * data holds the text, fw_query_size bytes, and then what it uses, as
 * "action name" strings ended by an empty one.
 */
typedef struct FwSeen
{
	FwKey		key;			/* must be first */
	FwStatus	status;
	bool		saved;			/* the table has what is here */
	bool		has_tree;		/* its row has one, which may be empty */
	uint32		checks;			/* FW_RISK_* */
	int32		day;			/* last seen, days in UTC */
	int			nroles;
	NameData	roles[FW_MAX_ROLES];	/* who ran it */
	pg_atomic_uint64 calls;
	FwSplit		split;
	int			encoding;		/* encoding of the text */
	char		data[FLEXIBLE_ARRAY_MEMBER];
} FwSeen;

#define FW_SEEN_USES(seen) ((seen)->data + fw_query_size)

typedef enum FwCheck
{
	FW_ALLOWED,
	FW_NO_RULE,
	FW_NOT_LOADED,				/* or not refreshed for too long */
	FW_IS_REFUSED
} FwCheck;

/* What happens to a statement */
typedef enum FwAct
{
	FW_ACT_RUN,
	FW_ACT_REPORT,				/* run it, and say what was found */
	FW_ACT_BLOCK
} FwAct;

/* One rule outside shared memory; query need not be terminated. */
typedef struct FwRule
{
	FwKey		key;
	bool		refused;
	bool		has_tree;		/* of a loaded one */
	uint32		checks;			/* to be saved; of a loaded one, if flagged */
	FwSplit		split;
	int32		day;
	int			encoding;
	const char *query;
	int			query_len;
} FwRule;

/* A tree waiting to be saved to its statement's row */
typedef struct FwTree
{
	FwKey		key;
	int			len;			/* 0 if the statement is to get none */
	char	   *data;
} FwTree;

/* What a statement does with a table or function */
typedef enum FwAction
{
	FW_USE_SELECT,
	FW_USE_INSERT,
	FW_USE_UPDATE,
	FW_USE_DELETE,
	FW_USE_FUNCTION
} FwAction;

typedef struct FwUse
{
	FwAction	action;
	char	   *name;			/* qualified, in UTF-8 */
	List	   *columns;		/* of a table: names in UTF-8, or "*" */
} FwUse;

/* A known object, hashed as raw bytes like FwKey. */
typedef struct FwObjectKey
{
	NameData	dbname;
	NameData	rolename;
	uint32		action;
	char		name[FW_OBJECT_NAME_LEN];	/* qualified, in UTF-8 */
} FwObjectKey;

typedef struct FwObject
{
	FwObjectKey key;
	bool		sealed;			/* a column not known is worth a report */
	bool		templated;		/* templates may allow statements on it */
} FwObject;

typedef struct FwCountKey
{
	NameData	dbname;			/* empty when there is no room to tell */
	NameData	rolename;
	uint32		check;			/* FW_RISK_*, or 0 */
} FwCountKey;

/* A known column of a table action, hashed as raw bytes like FwKey. */
typedef struct FwColumnKey
{
	FwObjectKey object;
	NameData	column;
} FwColumnKey;

typedef struct FwColumn
{
	FwColumnKey key;
} FwColumn;

/* The last statements that were blocked or reported, for a person to see why. */
#define FW_MAX_RECENT	100
#define FW_RECENT_LEN	256		/* bytes kept of each one's text */

typedef struct FwRecent
{
	TimestampTz at;
	NameData	dbname;
	NameData	rolename;
	FwKind		kind;
	bool		blocked;
	uint32		checks;
	char		reason[64];
	uint8		digest[FW_DIGEST_LEN];
	int			encoding;		/* encoding of query[] */
	char		query[FW_RECENT_LEN];
} FwRecent;

/* What shared memory holds, for the status view */
typedef struct FwStats
{
	TimestampTz synced;			/* 0 never */
	int			approved;
	int			refused;
	int			unsaved;
	int			noted;			/* observed and pending */
	int			objects;
	int			columns;
} FwStats;

/* A split rule, as templates see it */
typedef struct FwMember
{
	FwKey		key;
	FwSplit		split;
	int32		day;
	bool		flagged;
	bool		refused;
} FwMember;

/*
 * Rules of one owner and base that a template is formed from.  With more there
 * is no template: forming one takes time cubic in their number.
 */
#define FW_MAX_GROUP	64

typedef struct FwTemplateInfo
{
	int			rules;			/* unflagged ones */
	FwSplit		core;			/* the filters they all have */
	int			confirmations;
	int32		confirmed_day;
	bool		refused;
	bool		parent;			/* the core alone could be approved */
} FwTemplateInfo;

typedef enum FwVerdict
{
	FW_TPL_NONE,				/* fewer than two rules, or nothing shared */
	FW_TPL_REFUSED,
	FW_TPL_UNSUPPORTED,
	FW_TPL_UNCONFIRMED,
	FW_TPL_FITS
} FwVerdict;

/* decide.c */
extern FwAct fw_decide(FwMode mode, FwCheck check, bool templated,
					   uint32 checks, uint32 guard);

/* template.c */
extern void fw_template_describe(const FwMember *members, int count,
								 FwTemplateInfo *info);
extern FwVerdict fw_template_match(const FwKey *owner, const FwSplit *split,
								   int *confirmations);
extern void fw_parent_digest(const uint8 *base, const uint8 *filters,
							 int count, uint8 *digest);

/* GUC variables */
extern bool fw_log_decisions;
extern int	fw_mode;
extern bool fw_emergency_off;
extern int	fw_seal_after_days;
extern int	fw_max_rules;
extern int	fw_query_size;
extern char *fw_sensitive_functions;
extern char *fw_database;
extern char *fw_rule_set;

/* set while the firewall runs statements of its own, which it doesn't check */
extern bool fw_internal;

/* facts.c; see also below */
extern char *fw_convert(const char *text, int len, int from, int to);

/* store.c */
extern void fw_store_shmem_request(void);
extern void fw_store_shmem_startup(void);
extern void fw_require_loaded(void);
extern FwCheck fw_store_check(const FwKey *key);
extern bool fw_store_name_checks(const char *const *names, uint32 *flags);
extern const char *fw_store_check_name(int i);
extern bool fw_store_find(const FwKey *key, char **query, int *encoding,
						  uint32 *checks, char *uses, FwSplit *split);
extern bool fw_store_has_room(const FwKey *key);
extern bool fw_store_learn(const FwKey *key, const char *query, int encoding,
						   uint32 checks, const FwSplit *split);
extern bool fw_store_see(const FwKey *key, FwStatus status, const char *query,
						 int encoding, uint32 checks, const char *uses,
						 int uses_len, const NameData *role,
						 const FwSplit *split);
extern uint32 fw_store_seen_checks(const FwKey *key);
extern void fw_store_objects_known(const FwObjectKey *keys, int count,
								   bool *known, bool *sealed,
								   bool *templated);
extern bool fw_store_columns_known(const FwObjectKey *object,
								   const List *columns);
extern void fw_store_count_checks(const char *dbname, const char *rolename,
								  uint32 checks);
extern bool fw_store_seen_again(const FwKey *key, FwStatus status,
								uint32 checks, const NameData *role);
extern void fw_store_foreach_count(void (*callback) (const FwCountKey *key,
													 uint64 count, void *arg),
								   void *arg);
extern int	fw_store_unsaved_seen(FwSeen **seen, int limit);
extern void fw_store_saved_seen(FwSeen *const *seen, int count);
extern bool fw_store_forget(const FwKey *key);
extern bool fw_store_has_unsaved(void);
extern int	fw_store_unsaved(FwRule *rules, int limit);
extern void fw_store_saved(const FwRule *rules, int count);
extern uint32 fw_store_load(const FwRule *rules, uint64 count);
extern void fw_store_synced(void);
extern uint64 fw_store_generation(void);
extern void fw_store_trees_ready(bool ready);
extern bool fw_store_records_trees(void);
extern bool fw_store_wants_tree(const FwKey *key);
extern void fw_store_put_tree(const FwKey *key, const char *data, int len);
extern bool fw_store_has_unsaved_trees(void);
extern int	fw_store_unsaved_trees(FwTree *trees, int limit);
extern void fw_store_saved_trees(const FwTree *trees, int count);
extern void fw_store_note_recent(const FwRecent *recent);
extern int	fw_store_members(const FwKey *owner, const uint8 *base,
							 FwMember *members, int limit, bool *refused);
extern uint64 fw_store_objects_generation(void);
extern int	fw_store_recent(FwRecent *recent);
extern void fw_store_stats(FwStats *stats);
extern void fw_object_key(FwObjectKey *key, const FwKey *owner,
						  FwAction action, const char *name);
extern bool fw_store_learn_object(const FwObjectKey *key);
extern int	fw_store_unsaved_objects(FwObject *objects, int limit);
extern void fw_store_saved_objects(const FwObject *objects, int count);
extern uint32 fw_store_load_objects(const FwObject *objects, uint64 count);
extern void fw_store_forget_objects(void);
extern bool fw_store_learn_column(const FwObjectKey *object, const char *column);
extern int	fw_store_unsaved_columns(FwColumn *columns, int limit);
extern void fw_store_saved_columns(const FwColumn *columns, int count);
extern uint32 fw_store_load_columns(const FwColumnKey *columns, uint64 count);
extern void fw_store_foreach(void (*callback) (const FwKey *key,
											   FwStatus status,
											   const char *query,
											   int encoding, uint64 calls,
											   void *arg),
							 void *arg);
extern bool fw_store_full_warning_due(void);
extern bool fw_store_module_warning_due(void);
extern void fw_count_warning(void);
extern void fw_count_error(void);
extern uint64 fw_warning_count(void);
extern uint64 fw_error_count(void);
extern void fw_reset_counts(void);

/* worker.c */
extern void fw_workers_init(void);
extern Datum fw_uses_array(const char *uses, bool *complete);
extern Datum fw_split_base(const FwSplit *split);
extern Datum fw_split_filters(const FwSplit *split);

/* sql_firewall.c */
extern char *fw_blocking_checks(void);
extern void fw_violation(const char *message, const char *detail_log);

/* deny.c */
extern void fw_deny_init(void);

/* normalize.c */
extern bool fw_is_generated_temp_name(const char *name);
extern char *fw_normalize(const char *query);
extern bool fw_has_comment(const char *source, int location, int len);
extern void fw_put_tokens(StringInfo out, const char *query);

/* fingerprint.c */
/*
 * Given what was hashed, which is the statement's tree (fwtree.h); len is 0 if
 * the statement is to get none.
 */
typedef void (*FwTreeFn) (const uint8 *digest, const char *tree, int len);
extern bool fw_fingerprint_query(const Query *query, uint8 *digest,
								 uint32 *risks, List **functions,
								 FwSplit *split, FwTreeFn keep);
extern bool fw_fingerprint_utility(const Node *stmt, const char *statement,
								   uint8 *digest, uint32 *risks);
extern void fw_sha256(const char *data, int len, uint8 *digest);
extern void fw_forget_names(void);

/* facts.c */
extern List *fw_collect_uses(const PlannedStmt *pstmt, const List *functions);
extern const char *fw_action_name(FwAction action);
extern char *fw_uses_text(const List *uses);

/* plancarry.c */
extern void fw_plan_attach(PlannedStmt *pstmt, const uint8 *digest,
						   uint32 risks, const List *functions,
						   const FwSplit *split);
extern bool fw_plan_fetch(const PlannedStmt *pstmt, uint8 *digest,
						  uint32 *risks, List **functions, FwSplit *split);

/* traits.c */
extern uint32 fw_find_traits(const Query *query, List **functions);

/* module.c */
extern uint32 fw_rules_assess(const Query *query);
extern char *fw_risk_list(uint32 risks);
extern uint32 fw_risk_flag(const char *name);
extern char *fw_trait_list(uint32 risks);

#endif							/* SQL_FIREWALL_H */
