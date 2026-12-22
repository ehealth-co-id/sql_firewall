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

#include "port/atomics.h"

typedef enum FwMode
{
	FW_MODE_DISABLED,
	FW_MODE_LEARNING,
	FW_MODE_PERMISSIVE,
	FW_MODE_ENFORCING
} FwMode;

/*
 * Identity of a rule.  The struct is hashed as raw bytes, so initialize it
 * with fw_key_init() to keep padding zeroed.
 */
typedef struct FwKey
{
	Oid			userid;
	Oid			dbid;
	uint64		queryid;		/* core query ID, or hash of utility text */
	uint64		relhash;		/* referenced relations (PostgreSQL 16+) */
	uint32		utility;		/* 1 for utility statements */
	uint32		padding;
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

static inline void
fw_key_init(FwKey *key, Oid userid, Oid dbid, uint64 queryid,
			uint64 relhash, bool utility)
{
	memset(key, 0, sizeof(*key));
	key->userid = userid;
	key->dbid = dbid;
	key->queryid = queryid;
	key->relhash = relhash;
	key->utility = utility ? 1 : 0;
}

#endif							/* SQL_FIREWALL_H */
