# Design: an intelligent firewall

Status: built, not installed anywhere. There is no separate pruning report: the
templates view shows when each was confirmed and how much it covers. The extension as built is
in [DESIGN.md](DESIGN.md).

## Goal

Stop SQL injection first, without becoming hard to run while applications change
daily. The firewall learns what is normal, blocks what clearly isn't, and leaves
the grey area to a person.

It works for one application in one database. Sharing what is learned between
many databases or roles, such as tenants, is optional (`rule_set`).

## Principles

- **Only a person widens `enforcing`.** Traffic, checks and templates propose.
- **Checks only refuse or inform.** None switches itself to blocking.
- **One place per decision.** The mode says how strict, one setting says what
  guard blocks, and approval decides about a statement.
- **It can always be turned off,** at once, for everyone.

## How a statement is decided

```text
emergency_off?             -> run, unchecked
refused?                   -> block
approved rule?             -> run
mode enforcing             -> confirmed template on enabled tables? run : block
mode guard                 -> rules not loaded or no digest? block
                              a check in guard_checks fires?  block
                              otherwise run and record as observed
mode permissive            -> run, log what guard would block
mode learning              -> run, and learn
```

`sql_firewall.denied_functions` blocks in every mode but `disabled`.

## What an administrator controls

| Control | Set | Meaning |
|---|---|---|
| `sql_firewall.firewall` | per role, database or server | `disabled`, `learning`, `permissive`, `guard`, `enforcing` |
| `sql_firewall.guard_checks` | per role, database or server | checks that block in `guard`; the others only log |
| `sql_firewall.rule_set` | per role or database | roles and databases that share what is learned |
| `sql_firewall.emergency_off` | server configuration only | stops all checking |
| approve, refuse | per statement or group | the decision about a statement |

`denied_functions` and `sensitive_functions` stay as they are.

- **`emergency_off`** can be set only in the configuration file, so a reload
  reaches every session and no `ALTER ROLE` setting overrides it. The mode alone
  is no off switch: a per-role mode overrides the server's.
- **`guard_checks`** defaults to `unknown_table, unknown_function,
  unknown_utility`. The default never grows, so an upgrade cannot start blocking
  a new check. An unknown name is reported and ignored.

## Checks

| Check | Fires on |
|---|---|
| `unknown_table` | a table and action (read, insert, update, delete) the rule set never used, system catalogs included |
| `unknown_function` | a function the rule set never used; immutable `pg_catalog` functions that are not sensitive are always known |
| `unknown_utility` | a utility statement, other than transaction control, `FETCH` and `CLOSE`; `DECLARE` and `EXPLAIN` are judged by their query |
| `unknown_column` | a column not used before on a sealed table action |
| `listed_function` | a built-in list: delay functions, functions that run SQL from text, and file, large object, signal and `dblink` functions |
| `no_where` | `UPDATE` or `DELETE` whose `WHERE` names no column of the target table |
| `constant_or` | an `OR` operand that is always the same and not false, or a column compared with itself |
| `constant_and` | such an operand under `AND`, the usual first probe; some ORMs write it too |
| `union` | a `UNION`, other than the one in a recursive CTE |
| `comment` | a comment in or after a top-level statement |

- What a view's own definition holds is not checked.
- Flags depend only on what the digest encodes, except `comment`, which is read
  from the text.
- Cached plans carry facts (tables, functions, flags). `guard_checks` is applied
  when the statement starts.
- A new check does not revoke approved rules. They stay allowed, and are
  reported when they match.
- The lists stay in the code until a name has to be added without a release.
  They are separate from `sensitive_functions`, which changes digests.

## What is learned

Two tables. Columns other than `status` hold evidence, not decisions.

**`sql_firewall.statements`**: one row per statement of a role or rule set.

| Status | Meaning |
|---|---|
| `approved` | learned in `learning` mode, or approved by a person; allowed |
| `observed` | ran under guard or permissive; allowed only by guard's checks |
| `pending` | blocked, waiting for a person |
| `refused` | always blocked in guard and enforcing |

Each row keeps the text without constants, the checks that fired, days seen, up
to 3 roles, and who approved it and when. Observed and pending rows have limits;
the oldest seen on one day only are dropped first, and drops are reported.

**`sql_firewall.objects`**: the tables with their actions, columns and functions
a rule set uses. It is learned in `learning` mode and from approvals, even when
the statement limit is reached, and can be edited by a person.

- **Guard traffic never adds a table, action or function.** It can add columns
  until a table action is sealed.
- **Sealing:** after 14 days without a new column. Days of use are not counted.
  `unknown_column` then applies. A release that needs a new column unseals it by
  hand, so this check may stay log-only for fast-changing applications.
- **DDL is never learned into a shared rule set.** It needs approval.
- **Candidates:** an observed read seen on 3 days, with no check firing, no
  locking, data-modifying CTE or volatile function, is listed for approval in
  bulk. In a shared rule set, 3 roles must also have run it. It is not allowed in
  `enforcing` until approved. Neither days nor roles are strong evidence against
  an attacker.

## Operating it

| Need | What there is |
|---|---|
| Find out before users call | counters of blocks and would-be blocks per role and check, for monitoring |
| See why | a view of recent blocks with role, check and statement |
| Review | pending and candidate statements grouped, with the number of roles; one decision for a group |
| Know what is protected | a status view: mode per role, blocking checks, rules loaded, `emergency_off` |

A guard with no blocking check protects very little, and the status view says
so.

## Rollout

1. Check what an injected statement could do with the application's privileges,
   and tighten them. This helps with or without a firewall.
2. Install, which needs a restart. Learn on a test system or a canary role, and
   run the other roles in `permissive`. With tenants, put them in one rule set.
3. Read the counts per check. Set `guard` with the checks that stayed quiet, a
   few roles first.
4. For an application upgrade: `permissive`, then a short `learning` session on
   new screens, then `guard`.

Guard fails closed: after a restart, or if rules are not refreshed for 10
seconds, every role in `guard` is blocked. Measure how long loading takes with
real rule counts before using it.

Watch during the log-only period: foreign-key cascades writing tables the
application never writes directly, generated table or sequence names,
and conditions like `1=1` written by an ORM.

## Rule generalization

For roles moving to `enforcing`. It adds little while roles run in `guard`.

A rule is one digest, so five optional search filters need up to 32 rules.
Application queries come from templates with optional parts, so one is formed
from approved rules, tested on what comes later, and dropped when refused.
Passing the test shows a template is useful, not that it is safe.

**Splitting.** A top-level `SELECT`, `UPDATE` or `DELETE` is split into a
**base** (the statement without its outermost `WHERE`) and **filters** (the
operands of its `AND`). `MERGE` and sensitive calls are not split. The base has
its own tag, so `DELETE ... WHERE` never yields the digest of a bare `DELETE`.

**Template.** Approved, unflagged rules of one owner and base that share a
filter. The shared filters are the core; the rest are optional and counted as
multisets, so `tag <> $1 AND tag <> $2` is one filter twice. A statement fits if
it has the whole core, at least the filters of one rule, and only supported
extras.

| Safeguard | Rule |
|---|---|
| Support | an optional filter is combined only if 2 rules have it |
| Confirmation | 2 distinct rules, each already fitted by the template built from earlier days only; rejected or template-allowed statements never count |
| Enabled tables | every table of the statement, views and subqueries included, is enabled; none is by default |
| Checks | a statement on which a check fires never matches |
| Refusal | turns off that base's template |
| Parent | the core alone is only proposed, when 3 rules share it and their other filters do not overlap; approval covers exactly the filters shown |
| Pruning | not built. The templates view shows the confirmation date and how much is used; the primary cannot see a standby's use |

The view shows why something is not allowed: `table not enabled`, `unconfirmed,
1 of 2`, `not enough support`, `flagged` or `refused`. The numbers are first
guesses.

Limits: dependent filters allow combinations the application never makes; an
extra filter can change results under `LIMIT`, `DISTINCT ON`, aggregates or
windows; only the outermost `WHERE` is split.

Where a view or policy condition sits, measured on PostgreSQL 18 only:
`UPDATE` through a simple view has it in the outermost `WHERE`; a
`security_barrier` view and row-level security use `securityQuals`; `SELECT`
through a view has it in the subquery.

## Stages

| Stage | Work | Blocks anything new |
|---|---|---|
| 1. See | facts, checks, statements and objects tables, counters, log-only | no |
| 2. Block | `guard`, `emergency_off`, recent blocks, grouped review, status view | yes, `guard` |
| 3. Widen | splitting, templates shown, then allowing, parents | no, it allows more in `enforcing` |

Blocking checks are switched on only after stage 1 has run on real traffic.

Reading a plan's tables and actions at `ExecutorStart` is tested on 15 to 19.
The cost of carrying facts and split digests is in the measurements in
[DESIGN.md](DESIGN.md).

## Not covered

- An injected read of ordinary data from tables and columns the application
  already uses.
- Wrong values, such as another user's ID. Use row-level security.
- Stolen credentials used within approved shapes.
- A superuser, and the known limits in [DESIGN.md](DESIGN.md).

## Later

- Limits per rule on rows and calls, confirmed by a person, log-only first.
- A model that explains pending statements. It gets facts only, never statement
  text, and cannot approve.
- Exporting a proven rule set to start a new tenant.
- A digest of new statements after each release.
- Requiring a filter that every rule on a table has, such as a tenant filter.

## Tests to write first

- Each check: a fixed file of attack statements that must fire it, and normal
  statements that must not.
- `emergency_off` overrides a per-role mode in an open session.
- Guard traffic adds no table, action or function; refused stays blocked.
- A new check is log-only; candidates are never allowed without approval.
- Templates: `id` and `customer_id` learned, no `WHERE` rejected; `tag <> $1`
  alone rejected after `tag <> $1 AND tag <> $2`; `OR 1=1`, `MERGE` and
  sensitive calls never generalized; a parent inactive until approved and not
  widened later; one table not enabled means exact rules only.
