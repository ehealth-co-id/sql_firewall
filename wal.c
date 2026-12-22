/*-------------------------------------------------------------------------
 *
 * wal.c
 *		Changing the approved rules, and replaying those changes.
 *
 * A change writes one WAL record holding the whole approved rule set, the same
 * bytes as the rule file.  Replaying records in order therefore can't leave a
 * mixture, and a later change repairs an earlier failed file write.
 *
 * Copyright (c) 2026, eHealth.co.id (Aksara Digital Indonesia, PT)
 * Copyright (c) 2015, Uptime Technologies, LLC
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <unistd.h>

#include "access/xlog.h"
#include "access/xlog_internal.h"
#include "access/xloginsert.h"
#include "access/xlogreader.h"
#include "miscadmin.h"
#include "storage/fd.h"
#include "storage/lwlock.h"
#include "storage/proc.h"

#include "sql_firewall.h"

/*
 * Our resource manager ID, to be listed on the PostgreSQL wiki's
 * CustomWALResourceManagers page.  Changing it makes WAL written with the old
 * one impossible to replay.
 */
#define FW_RMGR_ID		190
#define FW_XLOG_RULES	0x00
#define FW_FILE_TMP		FW_FILE ".tmp"

/*
 * Log a new approved rule set, write it to the file and load it.
 *
 * DELAY_CHKPT_START keeps a checkpoint from completing between the record and
 * the rename: otherwise a crash there would replay from past the record and
 * lose the change.
 */
static void
publish(StringInfo snapshot)
{
	XLogRecPtr	lsn;
	int			renamed = -1;

	/* the likely failure, a full disk, happens before anything is logged */
	(void) fw_file_write(FW_FILE_TMP, snapshot->data, snapshot->len, ERROR);

	MyProc->delayChkptFlags |= DELAY_CHKPT_START;
	PG_TRY();
	{
		const char *logged = snapshot->data;

#ifdef FW_TEST_STALL
		/* tests log a record that replay cannot read */
		if (access(FW_FILE ".garble", F_OK) == 0)
		{
			char	   *copy = palloc(snapshot->len);

			memcpy(copy, snapshot->data, snapshot->len);
			copy[snapshot->len - 1] ^= 1;
			logged = copy;
		}
#endif
		XLogBeginInsert();
		XLogRegisterData((void *) logged, snapshot->len);
		lsn = XLogInsert(FW_RMGR_ID, FW_XLOG_RULES);
		XLogFlush(lsn);
#ifdef FW_TEST_STALL
		/* tests widen the window between the record and the rename */
		if (access(FW_FILE ".stall", F_OK) == 0)
			pg_usleep(6000000L);
#endif
		renamed = durable_rename(FW_FILE_TMP, FW_FILE, LOG);
	}
	PG_FINALLY();
	{
		MyProc->delayChkptFlags &= ~DELAY_CHKPT_START;
	}
	PG_END_TRY();

	/* the record is durable, so memory follows it even if the rename failed */
	fw_store_apply(snapshot->data, snapshot->len);

	if (renamed != 0)
		ereport(ERROR,
				(errmsg("sql_firewall changed the rules but could not replace file \"%s\"",
						FW_FILE),
				 errdetail("The change is in WAL at %X/%X and in shared memory.",
						   LSN_FORMAT_ARGS(lsn)),
				 errhint("The next rule change writes the file again; a restart before then loses this one.")));
}

/*
 * Add, delete or clear approved rules.  Returns false if there was nothing to
 * do, or no room for another rule.
 */
bool
fw_change_rules(FwChange change, const FwKey *key, const char *query,
				int encoding)
{
	StringInfoData snapshot;
	bool		approved = false;
	bool		found;

	if (RecoveryInProgress())
		ereport(ERROR,
				(errcode(ERRCODE_READ_ONLY_SQL_TRANSACTION),
				 errmsg("sql_firewall cannot change approved rules on a standby"),
				 errhint("Run it on the primary; the change is replicated here.")));

	LWLockAcquire(fw_store_writer_lock(), LW_EXCLUSIVE);

	found = key && fw_store_find(key, &approved, NULL, NULL);
	if ((change == FW_CHANGE_ADD &&
		 ((found && approved) || !fw_store_has_room())) ||
		(change == FW_CHANGE_DELETE && !(found && approved)))
	{
		LWLockRelease(fw_store_writer_lock());
		return change == FW_CHANGE_ADD && found && approved;
	}

	initStringInfo(&snapshot);
	fw_store_serialize(&snapshot,
					   change == FW_CHANGE_ADD ? key : NULL, query, encoding,
					   change == FW_CHANGE_DELETE ? key : NULL,
					   change == FW_CHANGE_CLEAR);
	publish(&snapshot);
	pfree(snapshot.data);

	LWLockRelease(fw_store_writer_lock());
	return true;
}

/*
 * Replay a change.  An error here would stop recovery, so problems are only
 * logged.
 */
static void
fw_redo(XLogReaderState *record)
{
	const char *data = XLogRecGetData(record);
	int			len = XLogRecGetDataLen(record);
	const char *problem;

	if ((XLogRecGetInfo(record) & ~XLR_INFO_MASK) != FW_XLOG_RULES)
		problem = "unknown record type";
	else
		problem = fw_format_problem(data, len);

	/*
	 * The change may have removed rules, so keeping the old ones could allow
	 * what the primary no longer does.  Keep none instead.
	 */
	if (problem)
	{
		ereport(LOG,
				(errmsg("sql_firewall discards all rules: cannot use the rule change at %X/%X: %s",
						LSN_FORMAT_ARGS(record->ReadRecPtr), problem),
				 errdetail("The record has %d bytes. The old rule file is renamed to \"%s\".",
						   len, FW_FILE ".bad"),
				 errhint("Upgrade sql_firewall here to the primary's version or later; the next rule change on the primary restores the rules.")));
		fw_store_discard();
		return;
	}

	/* write before returning, so that a restartpoint can't skip the change */
	if (!fw_file_write(FW_FILE_TMP, data, len, LOG) ||
		durable_rename(FW_FILE_TMP, FW_FILE, LOG) != 0)
		ereport(LOG,
				(errmsg("sql_firewall could not save the rule change at %X/%X",
						LSN_FORMAT_ARGS(record->ReadRecPtr)),
				 errdetail("It is in effect until the next restart.")));

	fw_store_apply(data, len);
}

static void
fw_desc(StringInfo buf, XLogReaderState *record)
{
	appendStringInfo(buf, "rule set of %u bytes", XLogRecGetDataLen(record));
}

static const char *
fw_identify(uint8 info)
{
	return (info & ~XLR_INFO_MASK) == FW_XLOG_RULES ? "RULES" : NULL;
}

static RmgrData fw_rmgr = {
	.rm_name = "sql_firewall",
	.rm_redo = fw_redo,
	.rm_desc = fw_desc,
	.rm_identify = fw_identify
};

void
fw_wal_init(void)
{
	RegisterCustomRmgr(FW_RMGR_ID, &fw_rmgr);
}
