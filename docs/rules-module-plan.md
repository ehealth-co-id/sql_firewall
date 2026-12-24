# Plan: rules that can be swapped at run time

Implements [rules-module-handover.md](rules-module-handover.md), cut to what
swapping needs. Learning will bring new risk checks and
generalizers, and they must go in without a restart.

Status: the module is built (`module.c`, `rules/`, `test/swap.sh`); not
released. The generalizer, `keys()` with `keys_report_only` and the one-item
rule of steps 1, 3 and 4, was built and then removed for
[question-design.md](question-design.md): the module only holds the checks.

## The whole design

One file, `sql_firewall_rules.so`, with one exported function.
See `sql_firewall_rules.h`: `checks` and `assess` for the risk checks, `keys` for
the generalizers.

- **To swap:** install the new file by rename. New connections use it; open ones
  keep the old one until they end.
- **To undo:** put the old file back.
- **To try a generalizer:** ship it with `keys_report_only`, read the log, then
  ship it again without.

## Rules that keep it safe

1. **The core has no copy of the checks.** Without a usable module it marks
   statements `unassessed`, which keeps them out of templates and candidates.
   The `unknown_*` checks, `comment` and the traits stay in the core.
2. **The core opens the file itself** (`dlopen`, `RTLD_LOCAL`, a fixed path under
   `pkglib_path`), once per backend, and checks PostgreSQL's magic block and the
   ABI. With `load_external_function()` a bad file would raise errors, and would
   break parallel queries in sessions already open.
3. **Results depend only on what the exact digest covers**, as the core keeps
   them per digest.
4. **Keys only look up existing approved rules**, when there is no exact rule and
   no check fired. A refused rule stops it. The exact digest never changes, and
   nothing is stored, so rules already learned work at once.
5. **Bits are append only.** The names of module checks go to a small array in
   shared memory, for the saver and the views. A module that gives a taken bit
   another name is not used.
6. **A name in `guard_checks` that is not known blocks** statements without a
   rule in `guard`. Otherwise a module that failed to load would silently stop
   protecting. So does a typo, which 1.0 only warns about.

## Steps

1. **Two prototypes.** Loading on 15 to 19: a swap, an open session, missing and
   bad files, a parallel query. And whether `x = 1` can be rewritten to the
   digest of `x IN (1, 2)`, for `int`, `bigint`, `varchar` and parameters.
2. **Core:** the loader, `assess` and the names. Called functions and traits stay
   in the core.
3. **Core:** `keys`, worked out at planning, carried on the plan, looked up in
   `enforcing`, reported in `permissive`.
4. **Module:** a list also allows one item, report only at first.
5. **Test** (`test/swap.sh`): the cases of step 1 with the real module.
6. **Release:** one last restart for the new core. After that, only the module.

## Left out until something needs it

- A `generalizers` setting: `keys_report_only` and swapping do that.
- Stored keys and a table change. They come back only if step 1 shows that the
  digest cannot be rewritten.
- A status view: the server log names the build. So there is no upgrade script.
- Moving templates or the `unknown_*` checks.
