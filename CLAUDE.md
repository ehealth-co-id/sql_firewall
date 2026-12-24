# sql_firewall

A PostgreSQL extension (15 to 19) that learns the statements each role runs and
reports or blocks the rest. User documentation is in `README.md`, how it works
in `docs/DESIGN.md`.

## Extend or replace

Do not add a mechanism beside one that does the same job. Before proposing or
building anything, say:

- which existing part it **extends or replaces** (read the code, not only the
  idea);
- which **attack** it stops, in a **mode that is in use**;
- what measurement would make us stop;
- who is its one owner, when more than one session is working.

## Layout

| Path | What |
|---|---|
| `sql_firewall.c`, `decide.c` | hooks, settings; whether a statement may run |
| `fingerprint.c` | canonical encoding of a query tree and its digest |
| `store.c`, `worker.c` | shared memory; the loader and saver |
| `template.c` | templates and parents |
| `module.c`, `rules/`, `sql_firewall_rules.h` | the rules module, swapped without a restart |
| `functions.c`, `sql_firewall--*.sql` | SQL interface |
| `test/`, `packaging/` | tests in containers; `.deb` and `.rpm` |

## Rules for changes

- **Digests of existing statements must not change.** A change that does needs
  `FW_ENCODING_VERSION` and says so, as learned rules stop matching.
- Schema changes to a released version need an upgrade script, and the library
  must work before `ALTER EXTENSION ... UPDATE` has run.
- **A check or a matcher that allows** depends only on what the exact digest
  covers, and can be switched to report only.
- A new node field fails the build until reviewed in `fingerprint_fields.txt`.

## Tests

```sh
test/in-container.sh 18    # one version
test/all.sh                # 15 to 19
test/full.sh               # everything but the benchmarks
test/swap.sh               # replacing the rules module
test/update.sh v1.0.0      # from a release to this tree, and back
test/trees.sh              # stored trees; REGRESS=... for PostgreSQL's SQL too
test/bench.sh 18           # cost; needs an idle machine
```

Run the full tests and benchmarks on the build workstation, not on a laptop.

## Care

- The repository is public: no hostnames, tenant or role names, or production
  figures in committed files.
- Production servers are changed only on an explicit go-ahead. Reading them:
  counts and settings, never tenant data or credentials.
- Commit and push only when asked.
