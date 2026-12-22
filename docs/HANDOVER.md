# Handover: replacing the core query ID

Written 2026-12-22 against commit 3489b33 on `master`.

## Where things stand

- The design is in [fingerprint-design.md](fingerprint-design.md). It has not
  been approved; its "Open decisions" table needs answers before phase 2.
- No extension code has changed. Only `docs/` was added.
- The existing tests pass on 15, 16, 17, 18 and 19 (41 each).
- The biggest risk, carrying a digest on cached plans, is settled. The
  prototype in `docs/prototype/` works on all five versions.

**Live security gap:** until phase 2 ships, a learned `pg_read_file('x')` also
allows `pg_read_file('/etc/passwd')`. The README mentions the general limit
(using `nextval`) but not this consequence. Do not learn statements that call
such functions, and revoke them from application users.

## Run it

```sh
test/in-container.sh 18         # existing tests; also builds the image
docs/prototype/run.sh 18        # prototype and query ID comparison
make test-containers            # tests on all versions (needs pg_config)
```

Set `ENGINE=docker` to use Docker instead of podman.

In the prototype output, `PLAN` means the planner ran and `START` means the
executor did. A `START` without a `PLAN` before it is a cached plan; its marker
must match the earlier one. Exactly one `MISSING` is expected, under "cached
while off, no reset". On 15 an error about `debug_parallel_query` is expected
too; that setting has another name there.

## Code map

| File | Role |
|---|---|
| `sql_firewall.c` | hooks and the decision; `check_query()` and `relation_hash()` are what we replace |
| `sql_firewall.h` | `FwKey`, the rule identity |
| `store.c` | shared memory and the rule file |
| `normalize.c` | display text; drives the core scanner |
| `functions.c`, `sql_firewall--1.0.sql` | SQL interface |
| `test/run.sh` | integration tests |

## Phases

Each phase should leave all tests passing on all five versions.

1. **Carrier.** Turn the prototype into `plancarry.c`, with `planner_hook` and
   the `ResetPlanCache()` assign hook. Do not use the digest for decisions yet.
   *Done when* tests cover generic plans, PL/pgSQL, and a mode change in an
   open session.
2. **Walker.** Write `fingerprint.c`, the field list and its CI check. Start
   with plain `SELECT`, then joins, subqueries, CTEs, set operations, window
   functions, DML and `MERGE`, then SQL/JSON and XML. Anything else fails
   closed. *Done when* the design's comparison table is a passing test and the
   regression queries list no unexpected unsupported nodes.
3. **Switch over.** New `FwKey`, file format, SQL version 1.1 and upgrade
   script. Remove `relation_hash()`. Update the README: limitations,
   export/import and the need to learn again. *Done when* no decision uses the
   core query ID and the overhead limit is met.
4. **Utility statements.** Token-stream hash and inner queries.
5. **Explanations.** Stored encodings and the nearest rule in the server log.

Phases 2 and 3 should be released together, since each change to the encoding
invalidates learned rules. Phase 4 changes utility rules, so include it in the
same release if possible.

## Traps

- Compute the digest before calling the planner; planning modifies the `Query`.
- Plans cached while disabled have no digest. Without `ResetPlanCache()`,
  enabling enforcing mode blocks existing sessions.
- `CREATE TABLE AS`, `REFRESH` and `BEGIN ATOMIC` queries reach `ExecutorStart`
  with query ID 0 and are let through when nested. They do get a digest, so
  they will need rules of their own. Existing tests for them will need
  attention.
- `planner_hook` has an extra `ExplainState *` argument on 19.
- Do not pin only the arguments of sensitive functions; the design shows the
  bypass.
- Do not hash `NodeTag` or enum numbers directly. They move between versions.
- Referential-integrity triggers run queries as the table owner. Those are
  separate rules.
- Parallel workers must stay exempt; the leader's plan was checked.

## Not verified

- The walker's cost. Only the carrier has been prototyped, and nothing has been
  benchmarked.
- The 15 to 18 carrier alongside other extensions with planner hooks, such as
  `pg_hint_plan` or Citus.
- Whether `invalItems` markers have side effects in long-running sessions with
  heavy DDL. The prototype covers one unrelated DDL statement.
- The default sensitive-function list, which was written from memory.

## Next step

Get answers to the open decisions, then start phase 1.
