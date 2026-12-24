# sql_firewall design

How the extension works, why, and what is not built yet. User documentation is
in [README.md](../README.md). The reasoning behind the
fingerprint is in [fingerprint-design.md](fingerprint-design.md).

## Layers

| Layer | Question it answers | State |
|---|---|---|
| Learned rules | Has this role run a statement like this before? | built |
| Checks, guard, templates | Is this unlike what the role does? | built; see [intelligent-firewall-design.md](intelligent-firewall-design.md) |
| Function deny list | Is this function off limits, whatever the rules say? | built |
| Object policy | Is this table, column or schema off limits? | proposed, prototype only |
| Client address | May this user connect from here? | not planned; `pg_hba.conf` does this |

## Code map

| File | Role |
|---|---|
| `sql_firewall.c` | hooks, settings, and reporting and recording what was decided |
| `decide.c` | whether a statement may run, by mode; no side effects |
| `fingerprint.c` | canonical encoding of a query tree, and its SHA-256 |
| `record.c`, `fwtree.h` | `fingerprint.c` compiled again, to record each statement's tree; its format |
| `plancarry.c` | carries the digest on a `PlannedStmt` |
| `normalize.c` | display text; drives the core scanner |
| `store.c` | rules, statements and known objects in shared memory |
| `traits.c` | traits of a query tree, and the functions it calls |
| `module.c` | opens the rules module; names of checks |
| `rules/` | the rules module: checks that can be replaced without a restart |
| `facts.c` | the tables, columns and functions a plan uses |
| `template.c` | templates and parents |
| `worker.c` | the workers between the rule table and shared memory |
| `deny.c` | function deny list |
| `functions.c`, `sql_firewall--*.sql` | SQL interface |
| `fingerprint_fields.txt`, `test/check_fields.pl` | fail the build on an unreviewed node field |

## Deciding about a statement

```
planner_hook           encode the Query, hash it, attach the digest to the plan
ExecutorStart_hook     read the digest, look the rule up, allow, warn or block
ProcessUtility_hook    the same for utility statements
after the statement    learn it, or note it as observed
```

- The digest is computed **before** planning, which modifies the `Query`.
- The decision is made at execution, because a cached plan skips the planner and
  the role or mode may have changed since.
- A statement with a node type the walker does not know has no digest. It is
  never allowed by a rule.
- A statement is learned only after PostgreSQL has accepted it, so one that
  fails the privilege check leaves no rule.
- The client is told only "Prohibited SQL statement". The role, database,
  reason, text with constants removed, and the call that approves it go to the
  server log.
- Parallel workers are exempt; the leader's plan was checked.

On 15 to 18 the digest travels in `PlannedStmt.invalItems`, which is a
workaround; on 19 it uses `extension_state`. Changing the mode or the
sensitive-function list resets the plan cache, so that no plan without a digest
survives.

`REFRESH MATERIALIZED VIEW CONCURRENTLY` runs statements of its own on tables
named `pg_temp_<oid>`, in a schema named `pg_temp_<n>`. Both numbers change, so
such names in a temporary schema are all fingerprinted alike.

Each backend keeps what planning reads from the catalogs (encoded names, and
each statement's flags and split digests), what a statement without a rule uses,
and template verdicts, so that repeating a statement costs little. Catalog
invalidations and reloads drop them.

## Rules and storage

A rule is identified by database name, role name, statement kind and digest.
It is approved (in the table), learned (waiting to be saved) or refused.
Statements without a rule are observed (they ran) or pending (rejected).

All of them are rows of `sql_firewall.statements` in the database named by
`sql_firewall.database`; only approved and refused rows are loaded, so only they
cause a reload. Observed and pending statements are kept apart in shared memory
too, and can never take the room of rules. PostgreSQL gives them transactions, crash safety,
replication and dumps. A table also means that a server without the library can
still recover.

```
approve, delete, reset   ordinary SQL writes; a trigger sends a relcache
                         invalidation, which commit records carry to standbys
loader worker            copies the table into shared memory, once a second
saver worker             saves learned rules and statements seen (primary only)
hooks                    read shared memory only
```

- Lookups never read the table, so they work in every database, for statements
  without a snapshot, and without recursion.
- The loader only reads, and the saver is a separate process, so a save that
  fails or blocks can't stop the loading.
- Rules that have not been refreshed for 10 s count as not loaded, so a dead or
  stuck loader can't keep a deleted rule allowed.
- Rows carry the fingerprint version, part of the key, so a restored row of
  another encoding can't swallow a new one. They also record the PostgreSQL
  major version that made them, which does not limit where they apply:
  `test/xver.sh` compares digests and `test/upgrade.sh` runs `pg_upgrade`.
- Query text is stored as bytes with its encoding, because converting it to the
  rules database's encoding can fail.
- Delete and reset lock the table against the saver, so that a rule waiting to
  be saved does not come back.
- The workers' statements and the administration functions' own are not
  checked.

### Trees

A digest says whether a statement was seen, and nothing else: whatever is to be
learned from a statement later needs the statement. So `statements.tree` keeps
the walk that makes the digest, with its boundaries (`fwtree.h`). Stripped of
them it is what was hashed, so a tree can always be checked against its row
(`test/treestrip.c`). Nothing reads trees yet.

- **No values.** Constants that the digest leaves out are not in it. A statement
  that calls a sensitive function is hashed with its constants, so it gets an
  empty tree, as does one whose tree is over 32 kB. NULL means not made yet.
- **Made while planning**, only if the statement's row has none. So a statement
  that never runs again never gets one. It then waits in the backend until the
  statement is stored, and in a fixed 4 MB of shared memory until the saver
  writes it. If that is full it is made again another time.
- **The encoder is compiled twice**, so that the walk that every planned
  statement takes pays nothing for recording.
- **Notes** (volatile and stable functions, views) are not part of the digest,
  and say only what was true when the tree was made. Nothing may allow a
  statement by them.
- **The format is stored**: tags and name kinds keep their numbers.

## Function deny list

`sql_firewall.denied_functions` needs two hooks. `object_access_hook` alone
misses trigger functions, event trigger functions and inlined SQL functions;
`fmgr_hook` alone misses built-ins. Asking for `fmgr_hook` also stops inlining,
and changing the list resets the plan cache for plans that already inlined a
listed function.

It applies in every mode but `disabled`, including `learning`, and can be set
per role or database.

## Tests

```sh
test/in-container.sh 18    # one version
test/all.sh                # 15 to 19, in parallel
test/bench.sh 18           # enforcing against disabled, many clients
test/try.sh FILE.sql       # which statements are learned but not recognised
REGRESS=... test/digests.sh REF   # did a change alter any fingerprint
```

When something does not match, set `sql_firewall.log_decisions = on`: every
check writes its decision, digest and statement to the server log.

`ENGINE=docker` uses Docker. `ENGINE` can also be the path of `wslc.exe`, but no
run with it has finished yet.

## Known limits

- Parameter values are never checked.
- A user function that passes its argument to a sensitive function hides it.
- The check happens after planning, which can run `IMMUTABLE` functions.
- `BEGIN ATOMIC` bodies are checked only as part of the calling statement.
- Fast-path calls and `CREATE EXTENSION` scripts need no rule. The deny list
  does cover fast-path calls.
- Views on 15, and `MERGE` on 15 and 16, encode differently from later
  versions, so those rules do not survive an upgrade.

## Open items

- Overhead: the target is under 5% on `pgbench -S`. On PostgreSQL 15 with 32
  cores (15 pairs of 5 s runs, December 2026), with 32 and 64 clients,
  `enforcing` was 2 to 3% lower on the prepared protocol and 9 to 10% lower on
  the simple one, so the target is missed there. `permissive` with nothing
  approved was 5 to 6% and 19 to 20% lower, measured before the last caching.
- Not tested: point-in-time recovery and `pg_rewind`.
- Explaining a rejection (the nearest rule) is not built.
- Not verified: the 15 to 18 digest carrier next to other planner hooks, such as
  `pg_hint_plan` or Citus.

## Proposed: object policy

Tables, columns and schemas a user may never touch, even with a learned rule.
None of it is in the extension. A prototype, in the git history under
`docs/prototype/policy/`, had 31
checks passed on 15 to 19, two of them recording known gaps.

Objects get a tag and roles list the tags they are denied, both as security
labels:

```sql
SECURITY LABEL FOR sql_firewall ON TABLE secrets IS 'secret';
SECURITY LABEL FOR sql_firewall ON COLUMN orders.card IS 'secret';
SECURITY LABEL FOR sql_firewall ON ROLE app IS 'deny=secret';
```

Labels bring transactions, crash safety, replication, `pg_dump` support and
rename tracking without storage code of our own. Only superusers may set them.

Checks would go in `ExecutorCheckPerms_hook` (tables and columns, including
through views and `COPY`) and `object_access_hook` (`TRUNCATE`, `DROP`). Access
is blocked if the session user **or** the current user is denied, so neither
`SET ROLE` nor `SECURITY DEFINER` gets around it. Modes behave as for the deny
list.

It is worth building only where it does more than PostgreSQL itself: unlike
`GRANT` it applies through views and `SECURITY DEFINER`, applies to superusers
and has a permissive mode. For "only this user's rows", use row-level security.

Before it can ship:

- Roles should inherit the restrictions of roles they belong to. The prototype
  does not, so an unlabelled login role is unrestricted.
- Close the DDL gap: in the prototype a labelled superuser can still run
  `ALTER TABLE ... DROP COLUMN` and `CREATE INDEX`. Review `LOCK`, `COMMENT`,
  triggers, rules and policies too.
- Speed: the prototype cost 8 to 11% on `pgbench -S` in short runs. Skip lookups
  when no `deny=` list applies, then read the role's label once per statement.
  Caching labels is risky, because a label change sends no invalidation.
- Deny lists only; allow lists would duplicate `GRANT`.
- Function tags cannot simply reuse the deny list's hooks: `needs_fmgr_hook`
  runs inside function lookup, where reading labels is risky. Prototype first.

Traps:

- `pg_dump` omits labels on built-in functions.
- Label every overload of a function.
- Dropping and recreating a table loses its label; schema labels are safer.
- `ExecutorCheckPerms_hook` has different arguments on 15.
- Not verified: `pg_upgrade`, labels on a standby, column tags on partitions
  queried directly, inheritance children, logical replication, and coexistence
  with `sepgsql` or `pgaudit`.
