# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-24

**Statements learned with 1.0 have to be learned again**, because digests
changed. See [From 1.0](README.md#upgrade-and-uninstall).

### Added

- Each statement's tree, the walk that makes its digest, is kept in the new
  column `statements.tree`, whose SHA-256 is the digest. Needs
  `ALTER EXTENSION sql_firewall UPDATE`.
- The risk checks are in a rules module, `sql_firewall_rules`, which can be
  replaced without a restart. It is a package of its own, which the main one
  needs. Without it statements are marked unassessed.

### Changed

- Digests of all statements (encoding version 3).
- A name in `sql_firewall.guard_checks` that no check has makes guard block
  every statement without a rule. It was ignored.
- Fingerprinting and learning use less CPU.

### Fixed

- A session's caches stay valid after an out-of-memory error. Guard could miss
  that a statement calls an unknown function, or the server could crash.

## [1.0.0] - 2026-12-24

### Added

- PostgreSQL 15 to 19.
- Guard mode: a statement without a rule runs unless a chosen check fires, such
  as a table, function or utility statement never used.
- Approve and delete for single rules; pending, observed and refused
  statements, with review and candidate views and `sql_firewall_refuse()`.
- Shared rule sets, templates, parents and column sealing.
- Status, recent-block and check-count views.
- `sql_firewall.emergency_off`, `sql_firewall.denied_functions` and
  `sql_firewall.log_decisions`.
- `sql_firewall.firewall` can be set per role and database.
- deb and rpm packages.
- Tests.

### Changed

- Rules are identified by a SHA-256 fingerprint of the query tree, and by
  database and role name.
- Statements are checked before they run, including `EXECUTE` arguments, and
  rejected ones are logged. Only statements PostgreSQL accepts are learned.
- Approved rules are kept in a table in the database named by
  `sql_firewall.database`, which background workers copy into shared memory.
  They survive a major upgrade with `pg_upgrade`.
- `permissive` reports only what a check finds, once per statement.

### Removed

- PostgreSQL 9.4.
- `export_rule()` and `import_rule()`.

## [0.8.1] - 2015-09-23

By Satoshi Nagayasu.

### Added

- `COPYRIGHT`, `ChangeLog` and a compatibility section in the README.

### Fixed

- `unused-const-variable` warning on OS X.
- `sql_firewall_import_rule()` checks the file before importing it.
- Query jumbling uses relation and function names instead of OIDs.

## [0.8] - 2015-08-24

By Satoshi Nagayasu. The first public release.

[1.1.0]: https://github.com/ehealth-co-id/sql_firewall/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/ehealth-co-id/sql_firewall/compare/v0_8_1...v1.0.0
[0.8.1]: https://github.com/ehealth-co-id/sql_firewall/compare/v0_8...v0_8_1
[0.8]: https://github.com/ehealth-co-id/sql_firewall/releases/tag/v0_8
