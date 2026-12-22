/*-------------------------------------------------------------------------
 *
 * sql_firewall.h
 *		Declarations shared by the sql_firewall modules.
 *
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
#include "port/atomics.h"
#include "storage/lwlock.h"

#define FW_DIGEST_LEN	32		/* SHA-256 */

/* Change this whenever fingerprint.c encodes the same statement differently. */
#define FW_ENCODING_VERSION	1

#define FW_MAX_PENDING	500
#define FW_FILE			"sql_firewall/rules"

typedef enum FwMode
{
	FW_MODE_DISABLED,
	FW_MODE_LEARNING,
	FW_MODE_PERMISSIVE,
	FW_MODE_ENFORCING
} FwMode;

typedef enum FwKind
{
	FW_KIND_QUERY,
	FW_KIND_UTILITY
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

typedef struct FwEntry
{
	FwKey		key;			/* must be first */
	bool		approved;		/* otherwise pending */
	bool		seen;			/* used by fw_store_apply() */
	pg_atomic_uint64 calls;
	int			encoding;		/* encoding of query[] */
	char		query[FLEXIBLE_ARRAY_MEMBER];	/* for display only */
} FwEntry;

typedef enum FwChange
{
	FW_CHANGE_ADD,
	FW_CHANGE_DELETE,
	FW_CHANGE_CLEAR
} FwChange;

/* GUC variables */
extern int	fw_mode;
extern int	fw_max_rules;
extern int	fw_query_size;
extern char *fw_sensitive_functions;

/* store.c */
extern void fw_store_shmem_request(void);
extern void fw_store_shmem_startup(void);
extern void fw_require_loaded(void);
extern bool fw_store_allows(const FwKey *key);
extern bool fw_store_find(const FwKey *key, bool *approved, char **query,
						  int *encoding);
extern bool fw_store_has_room(void);
extern void fw_store_add_pending(const FwKey *key, const char *query,
								 int encoding);
extern void fw_store_remove_pending(const FwKey *key);
extern void fw_store_foreach(void (*callback) (FwEntry *entry, void *arg),
							 void *arg);
extern LWLock *fw_store_writer_lock(void);
extern const char *fw_snapshot_problem(const char *data, int len);
extern void fw_store_serialize(StringInfo out, const FwKey *add,
							   const char *query, int encoding,
							   const FwKey *drop, bool empty);
extern void fw_store_apply(const char *data, int len);
extern bool fw_file_write(const char *path, const char *data, int len,
						  int elevel);
extern void fw_count_warning(void);
extern void fw_count_error(void);
extern uint64 fw_warning_count(void);
extern uint64 fw_error_count(void);
extern void fw_reset_counts(void);

/* wal.c */
extern void fw_wal_init(void);
extern bool fw_change_rules(FwChange change, const FwKey *key,
							const char *query, int encoding);

/* deny.c */
extern void fw_deny_init(void);

/* normalize.c */
extern char *fw_normalize(const char *query);
extern void fw_put_tokens(StringInfo out, const char *query);

/* fingerprint.c */
extern bool fw_fingerprint_query(const Query *query, uint8 *digest);
extern bool fw_fingerprint_utility(const Node *stmt, const char *statement,
								   uint8 *digest);
extern void fw_sha256(const char *data, int len, uint8 *digest);

/* plancarry.c */
extern void fw_plan_attach(PlannedStmt *pstmt, const uint8 *digest);
extern bool fw_plan_fetch(const PlannedStmt *pstmt, uint8 *digest);

#endif							/* SQL_FIREWALL_H */
