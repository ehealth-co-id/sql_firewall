# sql_firewall design

How the extension works and why, as of 1.1. User documentation, with the modes,
settings and views, is in [README.md](../README.md). What may come next is in
[question-design.md](question-design.md).

The goal is to stop SQL injection without becoming hard to run while
applications change daily: learn what is normal, block what clearly isn't, and
leave the rest to a person.

## Principles

- **Only a person widens `enforcing`.** Traffic, checks and templates propose.
- **Checks only refuse or inform.** None switches itself to blocking.
- **One place per decision.** The mode says how strict, `guard_checks` what
  guard blocks, and approval decides about a statement.
- **It can always be turned off,** at once, for everyone. `emergency_off` is read
  from the configuration file only, so no per-role setting overrides it.
- **What identifies a rule stays in the core.** What is an opinion about a
  statement may be swapped.

## Layers

| Layer | Question it answers |
|---|---|
| Rules | Has this role run this statement before? |
| Checks, guard | Is this unlike what the role does? |
| Templates, parents | May this run in `enforcing` without a rule of its own? |
| Function deny list | Is this function off limits, whatever the rules say? |

Client addresses are `pg_hba.conf`'s job, and rows of one user row-level
security's.

## Code map

| File | Role |
|---|---|
| `sql_firewall.c` | hooks, settings, and reporting and recording what was decided |
| `decide.c` | whether a statement may run, by mode; no side effects |
| `fingerprint.c`, `fwtree.h` | the tree of a query, which is what is hashed |
| `plancarry.c` | carries the digest on a `PlannedStmt` |
| `normalize.c` | display text and the tokens of utility statements |
| `store.c` | rules, statements, known objects and waiting trees in shared memory |
| `worker.c` | the workers between the tables and shared memory |
| `facts.c` | the tables, columns and functions a plan uses |
| `traits.c` | traits of a query tree, and the functions it calls |
| `module.c`, `sql_firewall_rules.h` | opens the rules module |
| `rules/` | the rules module: checks that can be replaced without a restart |
| `template.c` | templates and parents |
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

```
emergency_off          run, unchecked
refused                block
approved rule          run
enforcing              run if a confirmed template allows it, else block
guard                  block if rules are not loaded, there is no digest or a
                       check in guard_checks fires; else run, record as observed
permissive             run, report what a check finds
learning               run, and learn
```

The deny list blocks in every mode but `disabled`.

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

Each backend keeps what planning reads from the catalogs (encoded names, and
each statement's flags and split digests), what a statement without a rule uses,
and template verdicts, so that repeating a statement costs little. Catalog
invalidations and reloads drop them. Such a cache is changed only after whatever
can fail: an error aborts the transaction, but not what a connection keeps.

## Fingerprint

PostgreSQL's query ID groups statements for statistics, and ignores differences
that matter here: `nextval('a')` and `nextval('b')` have the same one, as do
`pg_read_file` of any two files and any two `LIMIT`s. It is 64 bits of an
unkeyed hash, and changes between major versions. So the firewall walks the
`Query` tree itself, after rewriting (views expanded, row-level security
applied), and takes the SHA-256 of what it writes.

| Part of a statement | In the digest |
|---|---|
| structure: command, join type, `DISTINCT`, sort direction, null-ness | its value |
| tables, columns, functions, operators, types, collations | their qualified names, resolved from OIDs, so `search_path` matters |
| ordinary constants, `LIMIT` | their type |
| pinned constants | their type and value |
| aliases, source locations, permission bookkeeping | nothing |

A constant is **pinned** if it is a `reg*` value or a boolean, or if the
statement calls a sensitive function (`sql_firewall.sensitive_functions`, or
anything that turns text into a `reg*` value). Then every constant of the whole
statement is, because a value can come from anywhere in the query:

```sql
SELECT pg_read_file(f) FROM (VALUES ('/etc/passwd')) v(f);
```

Only these differences are removed, and logic is never simplified, as removing
`OR 1 = 1` would remove the attack:

- the length of a list of constants or parameters in `IN` or `= ANY(ARRAY[...])`,
  and repeated rows of `VALUES`, unless pinned (`IN (1)` is a plain `=`, so it
  is another rule);
- the order of rows of `VALUES` and of operands of `AND` and `OR`;
- aliases, and the numbers in temporary schema names.

Utility statements are matched by their tokens, so whitespace, comments and the
case of unquoted words don't matter. The query inside `EXPLAIN`, `DECLARE` and
`CREATE TABLE AS` is encoded as a query. Savepoint and cursor names and the value
of `SET application_name` are ignored.

Digests are alike on 15 to 19, except for views on 15 and `MERGE` on 15 and 16.
Every node field is listed in `fingerprint_fields.txt` with its treatment, so a
new major version fails the build until each new field is decided.

## Rules and storage

A rule is identified by database name, role name, statement kind, digest and
`FW_ENCODING_VERSION`. Its status is `approved` (learned or approved by a
person) or `refused` (always blocked in guard and enforcing). Statements without
a rule are `observed` (ran) or `pending` (blocked). With `sql_firewall.rule_set`
several roles and databases share one owner.

All are rows of `sql_firewall.statements` in the database named by
`sql_firewall.database`; only approved and refused rows are loaded, so only they
cause a reload. Observed and pending statements are limited apart, and can never
take the room of rules. A table gives transactions, crash safety, replication
and dumps, and a server without the library can still recover.

```
approve, delete, reset   ordinary SQL writes; a trigger sends a relcache
                         invalidation, which commit records carry to standbys
loader worker            copies the table into shared memory, once a second
saver worker             saves learned rules, statements seen and trees (primary only)
hooks                    read shared memory only
```

- Lookups never read the table, so they work in every database, for statements
  without a snapshot, and without recursion.
- The loader only reads, and the saver is a separate process, so a save that
  fails or blocks can't stop the loading.
- Rules that have not been refreshed for 10 s count as not loaded, so a dead or
  stuck loader can't keep a deleted rule allowed. `guard` then blocks.
- Rows record the PostgreSQL major version that made them, which does not limit
  where they apply: `test/xver.sh` compares digests and `test/upgrade.sh` runs
  `pg_upgrade`.
- Query text is stored as bytes with its encoding, because converting it to the
  rules database's encoding can fail.
- Delete and reset lock the table against the saver, so that a rule waiting to
  be saved does not come back.
- The workers' statements and the administration functions' own are not
  checked.

### Trees

A digest says whether a statement was seen, and nothing else: whatever is to be
learned from a statement later needs the statement. So what is hashed is a tree,
the walk of the query with its boundaries, and `statements.tree` keeps it:
`sha256(tree) = digest`. Nothing reads trees yet. Utility statements have none.

- **No values.** Constants that the digest leaves out are not in it. A statement
  that calls a sensitive function is hashed with its constants, so it gets an
  empty tree, as does one whose tree is over 32 kB. NULL means not made yet.
- **Kept while planning,** only if the statement's row has none. So a statement
  that never runs again never gets one. It waits in the backend until the
  statement is stored, and in a fixed 4 MB of shared memory until the saver
  writes it. If that is full it is made again another time.
- **The format is the digest's** (`fwtree.h`). A change to a tag or a name kind
  changes digests, so it needs a new `FW_ENCODING_VERSION`, and everything has
  to be learned again.

## Checks

| Check | Fires on | Where |
|---|---|---|
| `unknown_table` | a table and action never used, system catalogs included | core |
| `unknown_function` | a function never used; immutable `pg_catalog` functions that are not sensitive are always known | core |
| `unknown_utility` | a utility statement without a rule, other than transaction control, `FETCH` and `CLOSE` | core |
| `unknown_column` | a column not used before on a sealed table action | core |
| `comment` | a comment in or after a top-level statement | core |
| `no_where` | `UPDATE` or `DELETE` whose `WHERE` names no column of the target | module |
| `constant_or`, `constant_and` | an operand that is always the same, or a column compared with itself | module |
| `union` | a `UNION`, other than in a recursive CTE | module |
| `listed_function` | delay functions, functions that run SQL from text, file, large object, signal and `dblink` functions | module |

What a view's own definition holds is not checked. Apart from `comment`, checks
depend only on what the digest encodes. The default of `guard_checks` is the
first three and never grows, so an upgrade cannot start blocking a new check.

## Known objects

`sql_firewall.objects` holds the tables with their actions and columns, and the
functions, that an owner uses. It is learned in `learning` mode and from
approvals, and can be edited by a person.

- Guard traffic never adds a table, action or function. It can add columns until
  a table action is sealed: `seal_after_days` without a new column.
- DDL is never learned into a shared rule set.
- A candidate is an observed read seen on 3 days, with no check, trait or
  volatile function, and in a shared rule set run by 3 roles. It is listed for
  approval in bulk, not allowed. Neither days nor roles are strong evidence
  against an attacker.

## Templates and parents

A rule is one digest, so five optional search filters need up to 32 rules. A
top-level `SELECT`, `UPDATE` or `DELETE` is therefore split into a **base**, the
statement without its outermost `WHERE`, and **filters**, the operands of its
`AND`. `MERGE` and sensitive calls are not split, and `DELETE ... WHERE` never
has the digest of a bare `DELETE`.

A template is formed from approved, unflagged rules of one owner and base. The
filters all of them have are required, others are optional if two rules have
them. It allows only:

- once two rules of later days have fitted it;
- on tables that a person enabled, views and subqueries included;
- statements on which no check fires, and while nothing of that base is refused.

A parent is the required filters alone, proposed when three rules share them and
have no other in common, and allowed only when approved. Passing these tests
shows a template is useful, not that it is safe: dependent filters allow
combinations the application never makes, and an extra filter can change results
under `LIMIT`, aggregates or windows.

## Rules module

`sql_firewall_rules.so` holds the checks that may change without a restart.
`sql_firewall_rules.h` is the interface: names of checks, and a function from a
query tree to those that fire.

- Each backend opens the file once (`dlopen`, `RTLD_LOCAL`, from
  `pkglibdir`), and checks its magic block and ABI. A bad file is reported
  instead of failing statements. To swap, install by rename: open connections
  keep the old one.
- Its results must depend only on what the digest covers, as the core keeps them
  by digest.
- Check bits are only added. Their names are in shared memory for the saver and
  the views, which never open the module.
- Without a usable module statements are unassessed, which keeps them out of
  templates and candidates. A name in `guard_checks` that no check has blocks in
  `guard`, so a module that failed to load cannot silently stop protecting.

Opening it costs every new connection about 0.5 ms of CPU.

## Function deny list

`sql_firewall.denied_functions` needs two hooks. `object_access_hook` alone
misses trigger functions, event trigger functions and inlined SQL functions;
`fmgr_hook` alone misses built-ins. Asking for `fmgr_hook` also stops inlining,
and changing the list resets the plan cache for plans that already inlined a
listed function.

## Tests

```sh
test/in-container.sh 18    # one version
test/all.sh                # 15 to 19, in parallel
test/full.sh               # everything but the benchmarks
test/swap.sh               # replacing the rules module
test/update.sh v1.0.0      # from a release to this tree, and back
test/trees.sh              # stored trees; REGRESS=... for PostgreSQL's SQL too
test/bench.sh 18           # enforcing against disabled, many clients
test/try.sh FILE.sql       # which statements are learned but not recognised
REGRESS=... test/digests.sh REF   # did a change alter any fingerprint
```

When something does not match, set `sql_firewall.log_decisions = on`: every
check writes its decision, digest and statement to the server log.

`ENGINE=docker` uses Docker.

## Known limits

- Parameter values are never checked, and `LIMIT` values are free.
- A user function that passes its argument to a sensitive function hides it,
  unless it is listed too.
- The check happens after planning, which can run `IMMUTABLE` functions.
- `BEGIN ATOMIC` bodies are checked only as part of the calling statement.
- Fast-path calls and `CREATE EXTENSION` scripts need no rule. The deny list
  does cover fast-path calls.
- A superuser can turn the firewall off.

## Open items

- Cost. 1.1 costs no more than 1.0 in long sessions. A new connection that runs
  one query pays 3 to 4% more CPU, all of it for opening the rules module.
  Against `disabled` the target of under 5% on `pgbench -S` was missed by 1.0
  (9 to 10% on the simple protocol, 2 to 3% on prepared); not measured again
  since fingerprinting became cheaper.
- Not tested: point-in-time recovery and `pg_rewind`.
- Explaining a rejection (the nearest rule) is not built.
- Not verified: the 15 to 18 digest carrier next to other planner hooks, such as
  `pg_hint_plan` or Citus.
