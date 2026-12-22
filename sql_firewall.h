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

#define FW_DIGEST_LEN	32		/* SHA-256 */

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
 * with fw_key_init().
 */
typedef struct FwKey
{
	Oid			userid;
	Oid			dbid;
	uint32		kind;
	uint8		digest[FW_DIGEST_LEN];
} FwKey;

typedef struct FwEntry
{
	FwKey		key;			/* must be first */
	pg_atomic_uint64 calls;
	int			encoding;		/* encoding of query[] */
	char		query[FLEXIBLE_ARRAY_MEMBER];	/* for display only */
} FwEntry;

/* GUC variables */
extern int	fw_mode;
extern int	fw_max_rules;
extern int	fw_query_size;
extern char *fw_sensitive_functions;

/* store.c */
extern void fw_store_shmem_request(void);
extern void fw_store_shmem_startup(void);
extern void fw_require_loaded(void);
extern bool fw_store_touch(const FwKey *key);
extern bool fw_store_add(const FwKey *key, const char *query, int encoding,
						 uint64 calls);
extern void fw_store_reset(void);
extern void fw_store_save(void);
extern void fw_store_foreach(void (*callback) (FwEntry *entry, void *arg),
							 void *arg);
extern void fw_count_warning(void);
extern void fw_count_error(void);
extern uint64 fw_warning_count(void);
extern uint64 fw_error_count(void);
extern void fw_reset_counts(void);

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

static inline void
fw_key_init(FwKey *key, Oid userid, Oid dbid, FwKind kind,
			const uint8 *digest)
{
	memset(key, 0, sizeof(*key));
	key->userid = userid;
	key->dbid = dbid;
	key->kind = kind;
	memcpy(key->digest, digest, FW_DIGEST_LEN);
}

#endif							/* SQL_FIREWALL_H */
