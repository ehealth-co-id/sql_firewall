# Design: a security fingerprint for sql_firewall

Status: implemented, with the differences listed below. Written 2026-12-22 against commit 3489b33.
The current design is in [DESIGN.md](DESIGN.md).

## As implemented

The text below is the design as proposed. The code differs as follows.

- Rules are keyed by database **name** and role **name**, not OIDs.
- Objects are always identified by name; there is no `object_identity`
  option.
- The SQL interface is still version 1.0, which had not been released.
  `sql_firewall_add_rule()` was removed; rules are replicated through WAL.
- A change of `sensitive_functions` does not discard the rules. Only the
  statements it affects get a different digest.
- The number of an external parameter (`$1`) is not encoded.
- In utility statements, the `search_path` setting is part of the digest, and
  the value of `SET application_name` is not.
- The core `queryid` is not stored.
- Explaining a rejection is not implemented.

## Summary

Today a rule is identified by PostgreSQL's core query ID. That ID groups
statements for statistics, so it deliberately ignores differences that matter
to a firewall. We replace it with our own fingerprint:

1. In `planner_hook`, walk the `Query` tree and write a canonical encoding.
2. Hash the encoding with SHA-256.
3. Carry the digest on the `PlannedStmt`, so cached plans keep it.
4. In `ExecutorStart`, look the digest up and allow or block.

A prototype of steps 2 to 4 works on PostgreSQL 15 to 19. The walker in step 1
is the bulk of the remaining work.

## Why the core query ID is not enough

Measured with `prototype/run.sh` on 15 to 19:

| Statements | Same core ID? | Effect |
|---|---|---|
| `nextval('a')` / `nextval('b')` | yes, all | a rule covers other objects |
| `pg_read_file('x')` / `pg_read_file('/etc/passwd')` | yes, all | a rule covers any file |
| `LIMIT 1` / `LIMIT 1000000` | yes, all | bulk reads match |
| `IN (1,2)` / `IN (1,2,3)` | 15 to 17: no; 18, 19: yes | false alarms |
| `t` / `t z` | 15 to 17: yes; 18, 19: no | false alarms |
| `a AND b` / `b AND a` | no, all | false alarms |

Other problems:

- The ID is 64 bits of an unkeyed, non-cryptographic hash.
- `BEGIN ATOMIC` bodies have no ID, so they are not checked separately.
- Utility statements match by exact text, including whitespace and comments.
- `relation_hash()` exists only because 18 stopped hashing relation OIDs.

## Goals

- Block a statement whose structure, objects or sensitive literals were not learned.
- Give the same result for the same statement on 15 to 19, except where noted.
- Fail closed on anything the walker does not understand.
- Reduce false alarms from aliases, `IN` list length and operand order.

## Non-goals

- Judging parameter values. `pg_read_file($1)` is the application's decision.
- Semantic equivalence beyond the rules listed below.
- Anomaly scoring. Decisions must be exact and explainable.
- Rules that survive a major upgrade. Rewritten trees differ between majors
  (18 adds `RTE_GROUP`, for example), so the rule file stays tied to one major.

## Flow

```
planner_hook                          ExecutorStart_hook
  Query (rewritten)                     PlannedStmt
    -> canonical encoding                 -> read digest
    -> SHA-256                            -> missing or "unsupported": reject
    -> plan as usual                      -> look up {user, db, kind, digest}
    -> attach digest to PlannedStmt       -> allow, learn, warn or block
```

The decision stays in `ExecutorStart`: a cached plan skips the planner, and the
user or the mode may have changed since planning.

The digest must be computed **before** calling the planner, which modifies the
`Query`. The tree is already rewritten at that point: views are expanded and
row-level security is applied. Changing a view or a policy therefore requires
learning its rules again. We accept that; the statement does something new.

### Carrying the digest

| Version | Carrier |
|---|---|
| 19 | a `DefElem` named `sql_firewall` in `PlannedStmt.extension_state`, the documented place for this |
| 15 to 18 | eight `PlanInvalItem` nodes appended to `PlannedStmt.invalItems`, with a private negative `cacheId`; each `hashValue` holds 4 bytes |

The 15 to 18 carrier is a workaround. It relies on the plan cache copying the
list and ignoring items with a `cacheId` that no system cache uses. The
prototype confirms the digest survives plan copying, reuse of generic plans,
PL/pgSQL, and unrelated DDL. Keep both carriers behind two functions,
`fw_plan_attach()` and `fw_plan_fetch()`.

If another extension's planner hook returns a plan without our digest, the
statement is rejected in enforcing mode.

### Mode changes

A plan cached while the firewall was disabled has no digest. Without action,
enabling enforcing mode would block every such statement in existing sessions.
The assign hooks for `sql_firewall.firewall` and
`sql_firewall.sensitive_functions` therefore call `ResetPlanCache()` when the
value changes. The prototype shows both the failure and the fix.

This keeps the disabled mode free: no fingerprint is computed.

## Canonical encoding

The encoding is a byte string: each node is a tag, then its fields in a fixed
order, each prefixed with its length. Tags are our own constants, not
PostgreSQL's `NodeTag` values. The string starts with a format version and a
kind (optimizable or utility).

### Field classes

Every field of every node type we walk belongs to one class:

| Class | Encoded as | Examples |
|---|---|---|
| structure | value | command type, join type, `DISTINCT`, sort direction, `Param` kind and number, lock strength, null-ness of a constant |
| object | resolved identity | relation, column, function, operator, type, collation |
| free literal | type only | ordinary `Const`, `LIMIT` value |
| pinned literal | type and value | see below |
| ignored | nothing | aliases, source locations, `varnosyn`, permission bookkeeping |

A node type or enum value the walker does not know makes the statement
"unsupported": rejected in enforcing mode, and in learning mode reported with a
warning and not learned.

### Object identity

Objects are encoded by qualified name:

- relation: schema, name, relation kind
- column: name, through the relation it belongs to
- function: schema, name, argument types
- operator: schema, name, operand types
- temporary objects: the fixed schema name `pg_temp`

Names come from resolved OIDs, never from the query text, so changing
`search_path` to reach another table changes the fingerprint.

Trade-off: a dropped and recreated object keeps its rules, and a renamed one
loses them. `sql_firewall.object_identity = 'oid'` selects the opposite, for
sites that prefer strictness. The digest then includes OIDs instead of names.

### Pinned literals

A literal is pinned if any of these hold:

1. Its type is a `reg*` type (`regclass`, `regproc`, ...). Encode the
   object's identity as above.
2. It is boolean.
3. The statement contains a **sensitive call**. Then every literal in the whole
   statement is pinned.

A sensitive call is a function in `sql_firewall.sensitive_functions`, or any
function or cast that returns a `reg*` type from text.

Rule 3 covers the whole statement on purpose. Pinning only the arguments is
bypassable, because the value can come from elsewhere in the query:

```sql
SELECT pg_read_file(f) FROM (VALUES ('/etc/passwd')) v(f);
```

Proposed default for the setting: `pg_read_file`, `pg_read_binary_file`,
`pg_stat_file`, `pg_ls_dir`, `lo_import`, `lo_export`, `set_config`,
`current_setting`, `pg_terminate_backend`, `pg_cancel_backend`, `dblink`,
`dblink_exec`, `dblink_connect`. Review it against each major's `pg_proc`.

### Canonicalization

Only these four, each with a test:

1. A list of constants, or of external parameters, of one type in
   `IN` / `= ANY(ARRAY[...])` is encoded once, without its length. Pinned
   literals are never collapsed.
2. Rows of a multi-row `VALUES` with identical encodings are encoded once.
3. Operands of `AND` and `OR` are encoded separately, then sorted by bytes.
   Duplicates are kept.
4. Aliases are ignored. Range-table entries are referred to by position.

Never simplify logic. `WHERE id = 1 OR 1 = 1` must stay different from
`WHERE id = 1`; removing the tautology would remove the attack.

`IN (1)` becomes a plain `=` during parsing, so it stays a separate rule from
`IN (1,2)`.

## Utility statements

A hand-written walker for every DDL node is not worth its cost.

- **`EXPLAIN`, `DECLARE CURSOR`, `CREATE TABLE AS`**: a hash of the options
  plus the fingerprint of the inner `Query`. Constants then no longer create
  one rule each.
- **`SAVEPOINT`, `RELEASE`, `ROLLBACK TO`**: ignore the savepoint name, which
  drivers generate.
- **Everything else**: hash the token stream from the core scanner. This drops
  whitespace and comments and folds the case of unquoted words. Literals are
  kept, so `SET x = 1` and `SET x = 2` stay different.

`normalize.c` already drives the core scanner. The exemptions for `EXECUTE`,
`PREPARE` and `DEALLOCATE` stay.

The query inside these statements is also planned and executed, so it needs its
own rule, as it reaches `ExecutorStart` with a digest.

## Data structures

```c
typedef struct FwKey
{
	Oid			userid;
	Oid			dbid;
	uint32		kind;			/* optimizable or utility */
	uint32		padding;
	uint8		digest[32];		/* SHA-256 of the canonical encoding */
} FwKey;
```

- `relhash` and `relation_hash()` go away.
- The core `queryid` moves to `FwEntry`, for joining with
  `pg_stat_statements` only. `compute_query_id = off` no longer breaks us.
- `FW_FILE_MAGIC` changes, so old files are ignored. The header also records
  the encoding version, `object_identity` and a hash of the sensitive-function
  list; a mismatch discards the rules with a log message.
- SQL interface version 1.1: the view and `sql_firewall_add_rule()` use
  `digest bytea` in place of `relhash`. An upgrade script is needed.

`userid` and `dbid` remain OIDs. Moving rules between clusters would need role
and database names in the export; that is a later addition.

## Explaining a rejection (last phase)

Store the canonical encoding with each rule, limited by a new
`sql_firewall.tree_size` (4096 bytes proposed; at 5000 rules, about 20 MB of
shared memory). On rejection, compare with the same user's rules and log the
nearest: "rule 12, plus an extra OR in WHERE".

Send this to the server log only. Telling the client would help an attacker.
Rules whose encoding is too long still match; they just have no explanation.

## Code layout

| File | Change |
|---|---|
| `fingerprint.c` (new) | walker, encoding, digest |
| `plancarry.c` (new) | `fw_plan_attach()`, `fw_plan_fetch()` |
| `sql_firewall.c` | add `planner_hook`; `check_query()` uses the digest; assign hooks |
| `normalize.c` | token-stream hash for utility statements |
| `store.c`, `functions.c`, SQL files | new key and file format |

## Keeping up with PostgreSQL

The main long-term cost is a new major adding a node field we silently ignore.

`fingerprint_fields.txt` will list every field of every walked node type with
its class. A CI script extracts the fields from the installed headers and fails
if one is missing from the list. Each new major then forces a decision.

## Tests

- Every row of the table above, asserting the desired result.
- The `VALUES` bypass, `'b'::text::regclass`, and a changed `search_path`.
- Cached plans: generic, PL/pgSQL, planned while disabled, mode changed in an
  open session.
- `BEGIN ATOMIC`: an unlearned body is blocked.
- PostgreSQL's own regression queries in permissive mode, to find unsupported
  nodes. None should crash; the unsupported ones should be listed.
- Planning overhead with `pgbench -S`, simple and prepared protocols. Proposed
  limit: 5% for simple, no measurable change for prepared.

## Known limits after this work

- Parameter values are never checked.
- A user function that passes its argument to a sensitive function hides it.
  Add such functions to `sql_firewall.sensitive_functions`.
- `LIMIT` values are free, since pinning them would break pagination.
- Constant folding can run immutable functions during planning, before the
  check. Checking in `planner_hook` as well would close this; see below.
- Fast-path function calls and `CREATE EXTENSION` scripts stay unchecked.

## Open decisions

| Question | Proposal |
|---|---|
| Default object identity: name or OID? | name |
| Contents of the sensitive-function default | the list above |
| Also reject in `planner_hook`, before constant folding? | later; it needs care to avoid counting twice |
| Keep 15 to 18, given the workaround? | yes; the prototype works |

## Alternatives considered

- **Core query ID plus a hash of pinned literals.** Much smaller, and it closes
  the `pg_read_file` and `nextval` holes. Keeps the false alarms and the 64-bit
  hash. This is the fallback if the full walker proves too costly.
- **Hashing `nodeToString()` output.** No walker needed, but it includes
  aliases, locations and OIDs, and changes with every major.
- **`post_parse_analyze_hook`.** Sees the query before rewriting, but has no
  way to pass a digest on, and misses queries stored already parsed.
- **Fingerprinting the plan.** Plans change with statistics.
