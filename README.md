# sql_firewall

A PostgreSQL extension that blocks SQL a role has not run before. It learns the
statements your application sends, then rejects or warns about any other, which
stops most SQL injection.

```sql
SELECT * FROM users WHERE id = 3;             -- learned
SELECT * FROM users WHERE id = 7;             -- allowed: only a constant differs
SELECT * FROM users WHERE id = 3 OR 1 = 1;    -- ERROR:  Prohibited SQL statement
```

PostgreSQL 15 to 19 are supported.

## Modes

| `sql_firewall.firewall` | What happens to a statement without a rule |
|---|---|
| `disabled` (default) | Nothing is checked |
| `learning` | It runs, and becomes a rule if PostgreSQL accepts it |
| `permissive` | It runs; a warning, once, if a check fires on it |
| `guard` | It runs, unless a check chosen to block fires on it |
| `enforcing` | It fails before it is executed, unless a template or parent allows it |

Statements run inside functions are checked too. A statement is accepted once it
has passed the privilege check and started to run.

## Install

### From a package

Download the package for your PostgreSQL major version (x86-64 only) from
[Releases](https://github.com/ehealth-co-id/sql_firewall/releases). The `.deb`
files are built on Debian 12 and the `.rpm` files on Enterprise Linux 9, both for
[PGDG](https://www.postgresql.org/download/)'s PostgreSQL.

```sh
sha256sum -c --ignore-missing SHA256SUMS
# Debian
sudo apt-get install ./postgresql-18-sql-firewall_VERSION-1_amd64.deb \
  ./postgresql-18-sql-firewall-rules_VERSION-1_amd64.deb
# EL 9
sudo dnf install ./sql_firewall_18-VERSION-1.el9.x86_64.rpm \
  ./sql_firewall_18-rules-VERSION-1.el9.x86_64.rpm
```

Installing changes no configuration and restarts nothing. After an upgrade,
restart the server to load the new library. Before removing the package, take
`sql_firewall` out of `shared_preload_libraries`.

### From source

You need PostgreSQL 15 to 19 with its server development files, a C compiler and
`make`. On Debian and Ubuntu:

```sh
sudo apt-get install build-essential postgresql-server-dev-18
```

Build and install, using the `pg_config` of the server that will load it:

```sh
git clone https://github.com/ehealth-co-id/sql_firewall
cd sql_firewall
make PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config
sudo make install PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config
```

Install it on **every** server of the cluster, including standbys and hosts you
restore backups to.

## Set up

The rules are kept in one database, which must already exist and should use the
encoding `UTF8`: in another, names it cannot represent are kept as `\xNN` and are
unknown again after a restart. This example uses
`mydb`, and a role `app` that the application connects as.

1. Add to `postgresql.conf`. If `shared_preload_libraries` is already set, add
   `sql_firewall` to its list.

   ```
   shared_preload_libraries = 'sql_firewall'
   sql_firewall.database = 'mydb'
   ```

2. Restart the server. The extension uses two background workers, so
   `max_worker_processes` needs two free slots.

3. Create the extension in that database, as a superuser:

   ```sh
   psql -d mydb -c 'CREATE EXTENSION sql_firewall'
   ```

This one installation checks every database of the cluster.

## Roll out

Turn the firewall on for the application role first, not for the whole server, so
that administrators are never locked out. A change to a role applies to its new
connections, so reconnect the application after each step.

1. **Learn.** Then run everything the application does, including rare jobs.

   ```sh
   psql -d mydb -c "ALTER ROLE app SET sql_firewall.firewall = 'learning'"
   ```

2. **Review** what was learned. Delete what should not be there (see below).

   ```sh
   psql -d mydb -c "SELECT dbname, kind, status, calls, query
                    FROM sql_firewall.sql_firewall_statements
                    WHERE rolename = 'app' ORDER BY dbname, query"
   ```

   Wait until no rule has the status `learned`. Those are still being saved.

3. **Watch.** Missing statements now run. One that looks ordinary passes quietly;
   one that a check finds something in gets a warning, once per statement. The
   checks are a table or function the role never used (`unknown_table`,
   `unknown_function`), a utility statement without a rule (`unknown_utility`),
   a `comment`, and `no_where`, `constant_or`, `constant_and`, `union` and
   `listed_function`. See how often each fired:

   ```sh
   psql -d mydb -c "SELECT * FROM sql_firewall.sql_firewall_checks"
   ```

   ```sh
   psql -d mydb -c "ALTER ROLE app SET sql_firewall.firewall = 'permissive'"
   ```

4. **Enforce**, once no new statements are being observed.

   ```sh
   psql -d mydb -c "ALTER ROLE app SET sql_firewall.firewall = 'enforcing'"
   ```

To check every role instead, set `sql_firewall.firewall` in `postgresql.conf` and
reload. Your own statements are then checked too.

## Daily use

The functions below need a superuser and must run in the rules database. If the
firewall is on for you, turn it off for that session:

```sh
export PGOPTIONS='-c sql_firewall.firewall=disabled'
```

This is also the way back in if `enforcing` locks a superuser out. Run
`unset PGOPTIONS` when you are done: only superusers may connect with it.

**Approve a rejected statement.** It is kept as `pending`, and the server log
prints the call that approves it. The view holds what was seen since the last
restart; `sql_firewall.statements` keeps it longer. To do it from the view:

```sh
psql -d mydb -c "SELECT sql_firewall_approve(dbname, rolename, digest)
                 FROM sql_firewall.sql_firewall_statements
                 WHERE rolename = 'app' AND status = 'pending'
                   AND query = 'SELECT * FROM users WHERE id = ?'"
```

**Delete a rule:**

```sh
psql -d mydb -c "SELECT sql_firewall_delete(dbname, rolename, digest)
                 FROM sql_firewall.sql_firewall_statements
                 WHERE rolename = 'app'
                   AND query = 'SELECT * FROM users WHERE id = ?'"
```

**Delete every rule:** `SELECT sql_firewall_reset();`

A change takes a second or two to take effect.

## Settings

| Setting | Default | Takes effect | Meaning |
|---|---|---|---|
| `sql_firewall.firewall` | `disabled` | reload, or per role, database, session (superuser) | The mode |
| `sql_firewall.emergency_off` | off | reload, configuration file only | Stops all checking, whatever the mode of a role or session |
| `sql_firewall.database` | `postgres` | restart | Database that holds the rules |
| `sql_firewall.guard_checks` | `unknown_table, unknown_function, unknown_utility` | per role, database, session (superuser) | Checks that block in `guard`; the others only log. A name that no check has blocks every statement without a rule |
| `sql_firewall.seal_after_days` | 14 | reload | Days without a new column until another one is `unknown_column` |
| `sql_firewall.max` | 5000 | restart | Most approved rules; at least 100 |
| `sql_firewall.query_size` | 1024 bytes | restart | Query text kept per rule, for display |
| `sql_firewall.rule_set` | empty | new sessions, per role or database (superuser) | Rule set shared by several databases or roles |
| `sql_firewall.denied_functions` | empty | per role, database, session (superuser) | Functions that may not run |
| `sql_firewall.sensitive_functions` | file, large object, settings, signal and `dblink` functions | reload | Statements calling these are matched with their constants |
| `sql_firewall.log_decisions` | off | per role, database, session (superuser) | Log every check with its digest |

`denied_functions` takes comma-separated names, or `schema.name`. It blocks them
whatever the rules say, in every mode but `disabled`, including `learning`. In
`permissive` mode they run with a warning.

```sql
ALTER ROLE app SET sql_firewall.denied_functions = 'pg_read_file, lo_export';
```

After changing `sensitive_functions`, statements that use an added or removed
function need new rules.

### One rule set for several databases or roles

`sql_firewall.rule_set` names a rule set shared by several databases or roles,
such as the tenants of one application. It is empty by default: each database
and role has rules of its own. A superuser sets it per role or database. New
connections use it, so reconnect pooled ones.

```sql
ALTER ROLE tenant42 SET sql_firewall.rule_set = 'shop';
```

If it is set in more than one place, PostgreSQL takes the role in that database,
then the role, then the database. `SHOW sql_firewall.rule_set` tells which one a
session uses.

A shared rule has the set's name as `dbname` and an empty `rolename`. A
statement learned for one member is allowed for all of them; PostgreSQL's
privileges still apply. `INSERT` and `UPDATE` match even if the tables' columns
are in a different order. `SELECT *` does not, and neither does an `INSERT` into
a table with a column default the others don't have.

## Guard

`guard` lets an application change without new rules, and blocks what it never
did: a table and action the role never used, a function, or a utility statement.
The default never grows, so an upgrade cannot start blocking something new. Add
checks by name once `sql_firewall.sql_firewall_checks` shows they stay quiet:

```sql
ALTER ROLE app SET sql_firewall.guard_checks =
  'unknown_table, unknown_function, unknown_utility, constant_or';
ALTER ROLE app SET sql_firewall.firewall = 'guard';
```

What a role uses is learned in `learning` mode and from approvals, and kept in
`sql_firewall.objects`. A table action with no new column for
`seal_after_days` days is sealed. A release that needs a new column unseals it
with `UPDATE sql_firewall.objects SET columns_changed = current_date WHERE ...`.

A foreign key's own statements are not judged by `guard` or `permissive`.

## Reviewing

`permissive` reports what `guard` would block, in the server log and in
`sql_firewall.sql_firewall_recent`. To decide about many statements at once:

```sql
SELECT status, uses, checks, statements, new_objects, example
FROM sql_firewall.review WHERE rolename = 'app';

SELECT sql_firewall_approve_all(dbname, rolename, digests)
FROM sql_firewall.review WHERE rolename = 'app' AND status = 'candidate';
```

Read `new_objects` first: approving makes them known to every later statement.
`sql_firewall_refuse()` and `sql_firewall_refuse_all()` refuse instead, which
also turns off the template and parent of what was refused.

## Templates and parents

Applications build queries with optional conditions. For `enforcing`, the
approved rules that differ only in their `WHERE` form a template: the filters
they all have are required, others are optional if two rules have them. A
template is used once two rules of later days have fitted it, and only on
tables that are enabled:

```sql
SELECT example, state, rules, confirmations FROM sql_firewall.templates;
UPDATE sql_firewall.objects SET templates = true
WHERE rolename = 'app' AND name = 'public.orders';
```

`permissive` reports what a template would allow, before any table is enabled. A
template allows combinations of filters that the application may never make, and
fitting it is no proof that a statement is safe.

Where 3 rules share filters and have no other in common, the shared filters can
be approved alone:

```sql
SELECT sql_firewall_approve_parent(dbname, rolename, base, core)
FROM sql_firewall.templates WHERE parent_possible AND rolename = 'app';
```

Approved parents are rows of `sql_firewall.parents`. Delete a row to withdraw
one.

## Views and functions

| Name | What it does |
|---|---|
| `sql_firewall.sql_firewall_statements` | Rules: `dbname`, `rolename`, `kind`, `digest`, `status`, `query`, `calls` |
| `sql_firewall.sql_firewall_stat` | `sql_warning` and `sql_error` counts |
| `sql_firewall.sql_firewall_checks` | Per database and role: statements without a rule (`no_rule`) and each check that fired. Superusers, or those granted |
| `sql_firewall_approve(dbname, rolename, digest)` | Approve a pending or observed statement |
| `sql_firewall_delete(dbname, rolename, digest)` | Delete a rule of any status |
| `sql_firewall_reset()` | Delete all rules |
| `sql_firewall_stat_reset()` | Clear all counts |
| `sql_firewall_refuse(dbname, rolename, digest)` | Refuse a statement |
| `sql_firewall.sql_firewall_status` | What is protected: emergency off, mode, blocking checks, rules loaded |
| `sql_firewall.sql_firewall_settings` | What roles and databases are set to |
| `sql_firewall.sql_firewall_recent` | The last 100 statements blocked or reported, and why |
| `sql_firewall.candidates` | Observed reads that may be approved: 3 days, nothing fired, 3 roles in a rule set |
| `sql_firewall.review` | Pending, candidate and flagged statements in groups |
| `sql_firewall.templates` | Templates, their state, and how many unapproved statements they cover |

The status is `approved`, `learned` (waiting to be saved), `pending` (rejected),
`observed` (ran without a rule) or `refused` (never allowed and
never learned). Only `approved` statements have a rule. Other users can be given the view with
`GRANT USAGE ON SCHEMA sql_firewall TO ...`; they see the query text and digest
of their own rules only.

## What counts as the same statement

A rule belongs to a database name, a role name and a SHA-256 digest of the
statement.

- For `SELECT`, `INSERT`, `UPDATE`, `DELETE` and `MERGE` the digest covers the
  query tree after name resolution and view expansion. Letter case, aliases, the
  order of `AND` and `OR` operands, the length of an `IN` list of two or more
  constants (`IN (1)` is `= 1`, which is another statement), the number of
  `VALUES` rows and ordinary constants do not matter.
- These constants do matter: booleans, values of `reg*` types, and every
  constant of a statement that calls a sensitive function or turns text into a
  `reg*` value.
- Other statements are compared token by token, constants included. Savepoint
  names and the value of `SET application_name` are ignored.

Rules name objects, not OIDs, so they stay valid after an object is dropped and
created again with the same definition.

`statements.tree` holds what was hashed for a statement, without the constants
the digest leaves out: `sha256(tree) = digest`. It is empty for a statement
matched with its constants or too large, NULL until the statement runs again,
and not used for any decision yet.

## Operating it

Rules are the `approved` rows of `sql_firewall.statements`, so they are
replicated, backed up and dumped like any table. Workers copy them into shared
memory, and statement checks read only that.

The table also keeps `observed` and `pending` statements, with what they use, up
to 3 roles that ran them and the number of days on which they were seen. It holds
at most 10,000 of those, dropping first what was seen on one day only, the
longest ago. Approving one also adds its tables and functions to
`sql_firewall.objects`.

In a rule set, DDL is not learned: it becomes `pending` until a person approves
it, because a rule would allow it in every database of the set. This includes
`CREATE TEMP TABLE`.

- **A server without the library enforces nothing.** It runs and replicates
  normally. Check each server, standbys included:

  ```sql
  SHOW shared_preload_libraries;
  ```

- **If the rules are not loaded, `enforcing` rejects everything** with "SQL
  firewall rules are not loaded". This happens briefly after a start, without
  the extension in the rules database, with no free worker slot, or when the
  rules have not been refreshed for 10 seconds. The server log says why.
- **Standbys** load the rules and enforce them. Make changes on the primary.
- **Synchronous replication:** a delete is not visible until the standby has
  confirmed it. While the standby is down, the deleted rule stays allowed, and
  learned rules are not saved.
- **Restarts** lose call counts and whatever is not yet saved. A standby cannot
  save, so it loses its `pending` and `observed` statements.
- **The rules database** cannot be dropped while a worker is connected to it,
  unless forced.
- **Major upgrades:** rules survive `pg_upgrade`. Install the package for the
  new version first, and add the library to the new cluster's
  `shared_preload_libraries`. No workers start and nothing is checked while it
  upgrades. Statements through a view, coming from PostgreSQL 15, and `MERGE`,
  from 15 or 16, are encoded differently by later versions: learn or approve
  them again. Watch the upgraded server in `permissive` before enforcing.
- **Fingerprint version:** rules made for another one are ignored.
- Superusers can edit the table directly, but use the functions: they also
  forget rules that are waiting to be saved.

## Changing rules without a restart

The risk checks (`no_where`, `constant_or`, `constant_and`, `union` and
`listed_function`) are in a second library, `sql_firewall_rules`. Each connection
opens it once, so a new file takes effect for new connections; open ones, pooled
ones included, keep the old.

Opening it costs each new connection about 0.5 ms of CPU, which a connection
pool does not notice.

It is a package of its own. Update only that one, and no restart is needed. From
source:

```sh
make -C rules PG_CONFIG=/usr/pgsql-18/bin/pg_config
sudo make -C rules PG_CONFIG=/usr/pgsql-18/bin/pg_config swap
```

It must be built for the server's major version. To install a file by hand, copy
it into the directory that `pg_config --pkglibdir` names under another name, then
`mv` it to `sql_firewall_rules.so`. **Never copy over the file in use**: that can
crash the server. To undo, put the old file back the same way. Standbys need it
too.

If the file is missing or cannot be used, the server log says why, and:

- `guard` still blocks what is unknown. If `guard_checks` names a check of the
  module, it blocks every statement without a rule.
- `permissive` does not report those checks.
- Statements learned or observed get the trait `unassessed`. No template is
  formed from them or allows them, and they are no candidates. An observed one
  loses the trait when it runs again with the module; an approved one keeps it.

To write a check, see `sql_firewall_rules.h` and `rules/sql_firewall_rules.c`.

## Upgrade and uninstall

**From 1.0, statements have to be learned again.** 1.1 computes other digests,
so no rule of 1.0 matches, and nothing 1.0 refused is refused. Known tables,
functions and columns stay. A role in `enforcing` would have everything blocked,
so first set it to `learning` or `permissive`.

Install both packages, restart, and run `ALTER EXTENSION sql_firewall UPDATE` in
the rules database. Until then the new library learns and enforces, but stores
no trees (see [DESIGN.md](docs/DESIGN.md#trees)). The update removes what 1.0
only observed or blocked; its approved and refused rows stay, ignored, so that
the 1.0 library still works on the tables. Refuse again what had been refused.
Once you won't go back:

```sql
DELETE FROM sql_firewall.statements WHERE fingerprint_version < 3;
DELETE FROM sql_firewall.parents WHERE fingerprint_version < 3;
```

**From any earlier build of sql_firewall**, rules cannot be carried over. Some
earlier builds wrote their own WAL records, which only they can replay.

1. Let standbys catch up, then shut every server down cleanly.
2. Install the new version and set `sql_firewall.database`. Leave the mode
   `disabled`.
3. Start the servers. In each database that has the old extension, run
   `DROP EXTENSION sql_firewall;`.
4. Run `CREATE EXTENSION sql_firewall;` in the rules database and roll out again.

Restoring a backup taken with such a build needs that build.

**To uninstall:**

1. Set the mode to `disabled`, and remove per-role settings:
   `ALTER ROLE app RESET sql_firewall.firewall;`
2. Run `DROP EXTENSION sql_firewall;` in each database that has it. In the rules
   database this deletes the rules.
3. Remove the `sql_firewall` lines from `postgresql.conf`, including
   `shared_preload_libraries`, and restart.

## Limitations

- Parameter values are never checked. A rule for `SELECT pg_read_file($1)`
  allows any file the role may read. Block such functions with
  `sql_firewall.denied_functions`.
- A function of your own that passes its argument to a sensitive function hides
  it. Add it to `sql_firewall.sensitive_functions`.
- `EXECUTE` needs a rule of its own if an argument is not a constant or a
  parameter.
- The check happens when execution starts, after planning. Planning can run
  `IMMUTABLE` functions.
- The body of a SQL function written with `BEGIN ATOMIC` is checked only as part
  of the statement calling it.
- Fast-path function calls and statements run by `CREATE EXTENSION` need no rule.
  `denied_functions` does cover fast-path calls.
- Point-in-time recovery and `pg_rewind` have not been tested.

## Development

Tests run in containers with podman, so no local PostgreSQL is needed. Set
`ENGINE=docker` to use Docker.

```sh
test/in-container.sh 18    # one version
test/all.sh                # 15 to 19, in parallel
test/swap.sh               # replacing the rules module
test/full.sh               # everything but the benchmarks, at once
test/cassert.sh            # assertions and sanitizers
test/upgrade.sh 15 18      # rules after pg_upgrade
test/update.sh v1.0.0      # from a release to this tree, and back
test/trees.sh              # stored trees; REGRESS=... for PostgreSQL's SQL too
test/bench.sh 18           # cost of enforcing mode
```

Packages are built and tested in containers too, into `dist/`:

```sh
packaging/build.sh deb 18   # or rpm
packaging/test.sh deb 18
```

To release, push a tag such as `v1.1.0` that starts with `default_version`. GitHub
Actions builds every package and attaches them to a draft release to publish.

[docs/DESIGN.md](docs/DESIGN.md) explains how it works,
[docs/question-design.md](docs/question-design.md) what may come next, and
[CHANGELOG.md](CHANGELOG.md) what changed in each version.

## Authors and license

Originally written by Satoshi Nagayasu at Uptime Technologies. Maintained by
eHealth.co.id (Aksara Digital Indonesia, PT). See [LICENSE](LICENSE).
