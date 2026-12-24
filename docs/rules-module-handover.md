# Handover: a separate rules module

Goal: change generalization and risk rules **without restarting PostgreSQL**, by
moving them into a second library that each backend loads for itself.

Status: a handover, kept as written against commit `bdb9073`. The module was
since built without generalizers; see [rules-module-plan.md](rules-module-plan.md).

## Read this first

- Rule changes are the only reason to do this. If switching rules on and off and
  editing lists is enough, build the switches and data tables instead (a
  registry and settings, no second library).
- Any table change
  needs an upgrade script (`sql_firewall--1.0--1.1.sql`), and replacing the core
  library still needs a restart.

## The idea

`shared_preload_libraries` loads `sql_firewall` once, in the postmaster; its
file is read again only at a restart. A library loaded *by a backend* with
`load_external_function()` is read from disk when that backend first needs it.
Replace the file, and new connections run the new rules. Open connections keep
the old ones until they end.

## Split

| Stays in the core (`sql_firewall`, preloaded) | Moves to the module (`sql_firewall_rules`) |
|---|---|
| shared memory, hooks, workers, views | risk checks (`risk.c`) |
| the exact digest (`fingerprint.c`), plan carrier | generalizers: templates (`template.c`), new ones |
| facts: tables, columns, functions (`facts.c`) | the built-in lists, such as listed functions |
| rule lookup (`store.c`), `decide.c` | |
| `unknown_table`, `unknown_function`, `unknown_utility`, `unknown_column` | |

Keep the `unknown_*` checks in the core. They are what `guard` blocks by
default, and must not depend on a second file loading.

**The exact digest never moves.** A module that changed it would silently stop
every learned rule from matching.

## Interface

The module exports one function returning a table of entries:

```c
#define FW_RULES_ABI 1

typedef struct FwGeneralizer
{
	const char *name;		/* as in sql_firewall.generalizers */
	uint32		version;
	/* extra lookup keys for a statement; returns how many */
	int			(*keys) (const Query *query, uint8 (*out)[FW_DIGEST_LEN], int max);
} FwGeneralizer;

typedef struct FwCheckRule
{
	const char *name;		/* as in sql_firewall.guard_checks */
	uint32		bit;		/* never reused */
	bool		(*fires) (const Query *query);
} FwCheckRule;

typedef struct FwRulesModule
{
	int			abi;
	const char *build;
	const FwGeneralizer *generalizers;
	const FwCheckRule *checks;
} FwRulesModule;
```

A generalizer only offers another key to try when no exact rule matches. So
removing one can only make the firewall stricter.

## What makes this hard

1. **Code outside a backend needs check names.** The saver and the views turn
   check bits into names (`fw_risk_list` in `worker.c` and `functions.c`), and
   workers must not load the module. Keep the bit-to-name table in shared
   memory, filled by the first backend that loads the module; bits are append
   only.
2. **A module that will not load.** With generalizers missing, fewer statements
   are allowed, which is safe. With flag checks missing, `guard` would silently
   stop blocking any that `guard_checks` names. Decide: fail closed for the
   roles that name one. Also, `load_external_function()` raises an error on a
   bad file, which would fail every statement. Prototype this before anything
   else.
3. **Two versions at once.** Behind a connection pooler, old and new rules run
   side by side until connections are recycled. Record the module's build with
   each stored key and in the status view, and test the `abi` on load.
4. **Cached plans carry flags** worked out when they were planned. That stays
   consistent, because a backend never reloads the module.
5. **Parallel workers** reload the leader's libraries from disk and may get a
   newer file. The firewall checks nothing in them; keep it so.
6. **Install by rename, never by copying over.** `rpm` and `dpkg` do; `cp` over
   a mapped library can crash running backends.
7. **It is code in every backend.** Load it from a fixed name in `pkglibdir`,
   owned by root. Never take the path from a setting a role can change.

## Stored keys

Add to `sql_firewall.statements` a column for the keys each generalizer gave a
learned statement, with its name and version. Keys of a version that is no
longer loaded must not match. Old rows have none until learned or approved
again.

## Steps

1. **Prototype loading** (hardest, do first): a module that only returns its
   build string. Show that a new connection sees a replaced file, an open one
   does not, and a missing or wrong-`abi` file leaves the server working. On 15
   to 19.
2. Introduce the registry inside the core, with `risk.c` as entries, and no
   behaviour change. Digests must match (`test/xver.sh`).
3. Move the registry into the module. Add the check names to shared memory.
4. Add the key column, the upgrade script and `sql_firewall.generalizers`
   (default empty). In `permissive`, report what a generalizer would allow.
5. First new generalizer: **a list of many also allows one item** (`IN (a, b)`
   allows `IN (a)`). It only allows narrower statements.
6. Packaging: ship both libraries; a package of the module alone for updates.

## Candidates after that

- **Column subsets:** the same `FROM`, `WHERE`, `ORDER BY` and `LIMIT`, selecting
  any of the columns that family already selects.
  Without that column limit it lets an injection read other columns of the same
  rows.
- Templates on a condition that several rules share, instead of one all of them
  have. A group whose
  statements share no condition among all of them forms no template.

## Tests to add

- A swap during an open session, as in step 1.
- Each generalizer: statements it must allow and attacks it must not
  (`OR 1=1`, an extra column, a second statement, a different table).
- `permissive` and `guard` report the same with and without the module.
- The assertion build (`test/cassert.sh`) with the module swapped mid-run.
- `bench.sh`: the first statement of a connection now loads a library.

## Where to look

| What | Where |
|---|---|
| Decision for a statement | `decide.c`, `check_statement()` in `sql_firewall.c` |
| Checks carried on plans | `fw_assess_query()` in `risk.c`, `plancarry.c` |
| Checks judged at run time | `unknown_checks()` in `sql_firewall.c` |
| Templates and parents | `template_refusal()` in `sql_firewall.c`, `template.c` |
| Per-backend caches to respect | `fingerprint.c`, `collect_uses()` |

## Open questions

- Fail closed or open when the module is missing, per mode?
- May a module add a check that `guard` blocks by default? Today the default
  never grows.
- Is a restart of a few seconds per release acceptable after all? If so, do not
  build this.
