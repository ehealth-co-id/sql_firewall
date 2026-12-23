# Plan: stages 2 and 3

The design is [intelligent-firewall-design.md](intelligent-firewall-design.md).
This file orders the work. One commit per numbered item.

## Where stage 1 stands

Done: shared rule sets, digests alike across versions, risk flags, facts,
`objects`, `emergency_off`, the `statements` table.

Items 1 to 15 are built. Next is the log-only install.

## A. Finish stage 1

1. **Step 5.** In `permissive`, evaluate on a miss what `guard` would block
   (`unknown_table`, `unknown_function`, `unknown_utility`, flags), add the
   `comment` check, count per role and check, and stop warning the client about
   a clean miss. The evaluation is one function that `guard` will also call.
2. **Leftovers from review.**
   - Refused rows keep their room when the rules are full.
   - Mark `uses` that did not fit.
   - Write and prune less under more than 1,000 unapproved statements; let a
     standby evict.
   - Report objects that did not fit: in `guard` they would look unknown.
3. Benchmark `permissive` with no rules, the path real traffic will take first.
   Measured on `pgbench -S` (15 pairs of 5 s runs, 32 and 64 clients), after all
   stages: every statement unapproved in `permissive`, 19-20% below `disabled`
   on the simple protocol and 5-6% on prepared (measured before the later
   caching rounds); every statement approved in
   `enforcing`, 9-10% simple and 2-3% prepared.

## B. Record what stages 2 and 3 need

Nothing is decided on these yet. They cannot be rebuilt from stored text, so
they go in before the tables are final.

4. A **base digest** and **filter digests** for each statement, next to the
   digest, which does not change. `test/xver.sh` compares them too.
5. What disqualifies a **candidate**: row locking, a data-modifying CTE, a
   volatile function.
6. **Columns** of each table action, by name. Stored with the object, not as
   objects of their own, which would use up the 20,000 limit.
7. Rules and objects **reload separately**.

## C. One log-only install, after E

All stages are built first. The first install is log-only: roles run in
`permissive`, and a canary role in `learning` so that there are approved rules
for templates to form from. Tables and fingerprint are final when the log-only
period ends; until then they may change.

So everything that would block or allow has a form that only reports:

| Feature | Reported in `permissive` |
|---|---|
| guard checks, refused statements | what `guard` would block |
| `unknown_column` | what a sealed table action would block |
| templates | what a template would allow in `enforcing`, without approving it |

## D. Stage 2: block

8. `guard`, `sql_firewall.guard_checks`, `sql_firewall_refuse()`. Test that
   `permissive` and `guard` fire the same checks.
9. Status view, and a view of recent blocks. The status view shows the checks in
   effect, since a mistyped name is ignored.
10. Grouped review, candidates, bulk approval. It shows which **new tables and
    functions** an approval adds, because they stay known for later statements.
11. Column sealing and `unknown_column`, log-only by default.

To settle while building 8:

- Plain `EXPLAIN` is not checked today; its tables must be.
- A foreign-key cascade runs as the table's owner and could be blocked for using
  the owner's unknown tables. Find how to recognise it on 15 to 19.
- Cost of judging every unapproved statement. If high, cache the verdict.

## E. Stage 3: widen

12. Benchmark carrying base and filter digests on cached plans.
13. Templates **shown only**, computed from the table.
14. Templates **allow**, on tables that are enabled.
15. Parents and the pruning report.

The design says templates add little while roles run in `guard`; they matter
for moving to `enforcing`.

## Gates

- **Blocking is switched on only after log-only results from real traffic.**
- Templates allow only after what they would allow has been read against real
  statements. Every threshold is a guess until then.
- Installing on a production server needs a separate go-ahead.

## Testing

PostgreSQL 15 for each commit, all five versions and `test/xver.sh` at the end
of A, B, D and E.

## Decided

Rules survive a major PostgreSQL upgrade: the key holds the fingerprint version
only. `test/upgrade.sh` upgrades a real cluster.
