# Custom WAL resource managers: risks and how to keep them simple

Custom WAL lets a PostgreSQL extension make its own state crash-safe and
replicated. Its largest risk is built in: a server that must replay such a
record without the library stops recovering, so an extension can cause a
database outage.

**`sql_firewall` no longer uses it.** Before any release it moved to an ordinary
table (see the last sections), so that a server without the library does not
stop recovering. What follows records the custom WAL design and what was
learned from it.

Use it when you control how every primary, standby and restore host is built.

## The simple design

One record type holds the **whole state**. There are no delta records, and the
last record wins.

```
primary                                      standby, or crash recovery

build the new state from shared memory
check that a reader will accept it
write and fsync a temporary file
  | DELAY_CHKPT_START
  | XLogInsert, XLogFlush    ------------>   redo: check the record
  | rename the file                                write and fsync the file
  | end of the delay                               rename it
update shared memory                               update shared memory
release the lock
wait for synchronous standbys
```

- Everything likely to fail, such as a full disk, happens before the record.
- After the record is flushed the change has happened, so nothing raises an
  error.
- A later change repairs an earlier failed file write.

The price is WAL volume, which grows with the square of the number of entries.

## Five rules

1. **Redo never raises an error**, which would stop recovery.
2. **The file holds the newest state or is absent**, never an older one.
3. **Never log what a reader would refuse.** Check the data and its size first.
4. **Never publish from incomplete memory.** If entries did not fit when
   loading, refuse changes that would drop them for good.
5. **Raise no error after the flush.** Warn instead.

## Risks and mitigations

| Risk | Mitigation | What remains |
|---|---|---|
| Library missing at replay stops recovery | Preload it on every primary, standby and restore host | Cannot be removed; archived WAL still needs the library |
| Error in redo stops recovery | Log problems, never raise them | A fatal error from PostgreSQL itself still stops it |
| Crash in redo repeats on every restart | Checksum, bounds checks, fuzz the parser | A bug can still crash |
| Checkpoint passes a record before its effect is saved | `DELAY_CHKPT_START` on the primary; redo saves before returning | None known |
| Old state returns when saving fails | Set the old file aside | A restart then loads nothing |
| Unusable or incomplete state gets logged | Rules 3 and 4 | None known |
| Primary and standby run different versions | Version the format; upgrade standbys first | An older standby discards its state |
| Failover loses an acknowledged change | Wait for synchronous standbys (below) | Changes that don't wait can be lost |
| WAL grows too fast | Document it | About 3 GB to learn 5,000 rules with 200-byte queries (estimate) |
| Another extension uses the same resource manager ID | Register the ID on the PostgreSQL wiki | ID 190 is not registered yet |
| Change is not transactional | None | Rollback does not undo it |
| Logical replication and `pg_upgrade` do not carry it | Document it | Set the state up again where needed |
| `pg_waldump` cannot describe the record without the library | None | Harder debugging |
| Services with disaggregated storage may not replay it (the PostgreSQL wiki's warning, not verified here) | None | May not run there |

Not tested: `pg_rewind` and point-in-time recovery.

## The synchronous replication gap

Synchronous replication does not protect a custom record by itself. PostgreSQL
waits for standbys when a transaction with an ID commits, and a function that
only logs custom WAL has none.

In a test on PostgreSQL 18, deleting a rule returned success while the
synchronous standby was down. After failover, the deleted rule was allowed
again.

The fix is to wait explicitly, after releasing your own locks:

```c
HOLD_INTERRUPTS();
SyncRepWaitForLSN(last_change, false);
RESUME_INTERRUPTS();
```

- **Hold interrupts.** The function asserts it, and still notices a cancel.
- **Pass `false`.** Only commit records make a standby report replay promptly,
  so this waits for flush even under `remote_apply`.
- **Wait on your own record's LSN.** `XactLastRecEnd` covers unrelated,
  unflushed WAL and can stall a call that changed nothing.
- **Wait only where it matters.** `sql_firewall` waits on approve, delete and
  reset. Learning does not wait: a `SELECT` would hang while a standby is down,
  and losing a learned rule only blocks its statement.

Cancelling the wait does not undo the change, and a failover may still lose it.

## What to test

- A crash between the record and the rename, with a checkpoint running.
- A primary and a standby that cannot write or rename the file, each followed by
  a restart. Run a checkpoint first, or replay hides stale state.
- A state file the server cannot read or write.
- A record the standby cannot read.
- A lower limit than the state needs, as on a promoted standby.
- A synchronous standby that is down: what waits, what doesn't, and cancelling.
- A build with assertions and sanitizers. Release builds skip assertions.

## The alternative: an ordinary table

A prototype in [prototype/table/](prototype/table/) needs no custom WAL:

- One table in one database holds the rules.
- A loader worker copies it into shared memory. Lookups read only shared
  memory, so they work from every database.
- A saver worker writes learned rules. It is separate so that a save that fails
  or blocks cannot stop the loading.
- A trigger sends a cache invalidation, which also reaches standbys. The workers
  check once a second.
- If the loader has not refreshed for 10 s, everything is blocked.

Its 25 checks passed on PostgreSQL 15, 18 and 19:

| | Result |
|---|---|
| Learning in read-only and rolled-back transactions | Saved |
| 16 clients learning 5,000 rules of 300 bytes | None lost; all saved in under 0.7 s; about 5 MB of WAL |
| Committed delete or approval, or a new learned rule, takes effect | About 1 s; up to 1.7 s seen |
| A rule that cannot be saved, or a locked table | Other rules keep working |
| Standby without the library | Keeps replicating (the custom WAL version stops) |
| Stuck loader | Deleted rule stays allowed up to 10 s, then everything is blocked |
| Terminated loader | Back after about 5 s |
| No free worker slot, or wrong database | Blocked as not loaded, with a log message |
| `kill -9`, promotion, second database, dump and restore | As wanted |

What it costs:

- Two workers and a designated database.
- Changes take about a second instead of being immediate.
- A server without the library runs **unprotected** instead of stopping.
- A delete waiting for a synchronous standby is not visible yet, so the rule
  stays **allowed on the primary** for as long as the wait lasts. The staleness
  limit does not catch this. The custom WAL version applies the delete locally
  first.

It replaced `wal.c`, `format.c` and the file code in `store.c`. The custom
WAL figure above, about 3 GB, is an estimate for 200-byte query text.

This is now built. Differences from the prototype are in
[DESIGN.md](DESIGN.md). Still to be tested: `pg_rewind` and point-in-time
recovery.

Notes from before building it:

- The firewall hooks must skip its own workers, or enforcing mode blocks the
  query that loads the rules.
- Rows need the fingerprint version and PostgreSQL major version, because a dump
  can now carry rules that will never match.
- Not yet covered: the hooks and fingerprints, pending rules, query text from
  databases with other encodings, `pg_rewind` and point-in-time recovery.

## Before adopting it

- Can every server that may replay this WAL load the library, including restore
  hosts years from now?
- Is the state small enough to log whole on each change?
- Would a table or another PostgreSQL facility do the job instead? Then you need
  no library for recovery.
