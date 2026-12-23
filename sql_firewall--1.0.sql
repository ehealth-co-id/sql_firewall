/* sql_firewall--1.0.sql */

-- complain if script is sourced in psql, rather than via CREATE EXTENSION
\echo Use "CREATE EXTENSION sql_firewall" to load this file. \quit

CREATE SCHEMA sql_firewall;

-- What is known about statements.  Only the table in the database named by
-- sql_firewall.database is used; a worker copies the approved and refused rows
-- into shared memory.  Columns other than status are evidence, not decisions.
CREATE TABLE sql_firewall.statements (
    dbname name NOT NULL,
    rolename name NOT NULL,
    kind int NOT NULL CHECK (kind IN (0, 1)),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    fingerprint_version int NOT NULL,
    pg_version int NOT NULL,
    encoding int NOT NULL,
    query bytea NOT NULL,       -- for display only, in that encoding
    status text NOT NULL
        CHECK (status IN ('approved', 'observed', 'pending', 'refused')),
    checks text[] NOT NULL DEFAULT '{}',    -- that fired
    traits text[] NOT NULL DEFAULT '{}',    -- against listing for approval
    base bytea,                 -- of a split statement, without its WHERE
    filters bytea[] NOT NULL DEFAULT '{}',  -- and the operands of that
    uses text[] NOT NULL DEFAULT '{}',      -- 'action name', see objects
    uses_complete boolean NOT NULL DEFAULT true,    -- false if cut short or learned
    roles name[] NOT NULL DEFAULT '{}',     -- some that ran it, at most 3
    first_seen date NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    last_seen date NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    days int NOT NULL DEFAULT 1,            -- on which it was seen
    decided_by name,            -- who approved or refused; NULL if learned
    decided_at timestamptz,
    PRIMARY KEY (dbname, rolename, kind, digest, fingerprint_version, pg_version)
);
SELECT pg_catalog.pg_extension_config_dump('sql_firewall.statements', '');

CREATE FUNCTION sql_firewall.rules_changed()
RETURNS trigger
AS 'MODULE_PATHNAME', 'sql_firewall_rules_changed'
LANGUAGE C;

-- Only approved and refused rows are loaded, so only they cause a reload.
CREATE TRIGGER inserted
    AFTER INSERT ON sql_firewall.statements FOR EACH ROW
    WHEN (NEW.status IN ('approved', 'refused'))
    EXECUTE FUNCTION sql_firewall.rules_changed();
CREATE TRIGGER updated
    AFTER UPDATE ON sql_firewall.statements FOR EACH ROW
    WHEN (OLD.status IN ('approved', 'refused') OR
          NEW.status IN ('approved', 'refused'))
    EXECUTE FUNCTION sql_firewall.rules_changed();
CREATE TRIGGER deleted
    AFTER DELETE ON sql_firewall.statements FOR EACH ROW
    WHEN (OLD.status IN ('approved', 'refused'))
    EXECUTE FUNCTION sql_firewall.rules_changed();
CREATE TRIGGER emptied
    AFTER TRUNCATE ON sql_firewall.statements FOR EACH STATEMENT
    EXECUTE FUNCTION sql_firewall.rules_changed();
ALTER TABLE sql_firewall.statements ENABLE ALWAYS TRIGGER inserted;
ALTER TABLE sql_firewall.statements ENABLE ALWAYS TRIGGER updated;
ALTER TABLE sql_firewall.statements ENABLE ALWAYS TRIGGER deleted;
ALTER TABLE sql_firewall.statements ENABLE ALWAYS TRIGGER emptied;

-- The tables, with what is done to them, and the functions that each database
-- and role, or rule set, is known to use.  Learned in learning mode; may be
-- edited.
CREATE TABLE sql_firewall.objects (
    dbname name NOT NULL,
    rolename name NOT NULL,
    action text NOT NULL
        CHECK (action IN ('select', 'insert', 'update', 'delete', 'function')),
    name text NOT NULL,         -- qualified, quoted where SQL needs it
    columns text[] NOT NULL DEFAULT '{}',   -- of a table; '*' is a whole row
    templates boolean NOT NULL DEFAULT false,   -- may templates allow on it?
    first_used date NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    columns_changed date NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    PRIMARY KEY (dbname, rolename, action, name)
);
SELECT pg_catalog.pg_extension_config_dump('sql_firewall.objects', '');
CREATE TRIGGER changed
    AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON sql_firewall.objects
    FOR EACH STATEMENT EXECUTE FUNCTION sql_firewall.rules_changed();
ALTER TABLE sql_firewall.objects ENABLE ALWAYS TRIGGER changed;

-- Bases whose shared filters a person approved without the others.
CREATE TABLE sql_firewall.parents (
    dbname name NOT NULL,
    rolename name NOT NULL,
    base bytea NOT NULL CHECK (octet_length(base) = 32),
    filters bytea[] NOT NULL,
    fingerprint_version int NOT NULL,
    pg_version int NOT NULL,
    decided_by name,
    decided_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (dbname, rolename, base, filters, fingerprint_version, pg_version)
);
SELECT pg_catalog.pg_extension_config_dump('sql_firewall.parents', '');
CREATE TRIGGER changed
    AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON sql_firewall.parents
    FOR EACH STATEMENT EXECUTE FUNCTION sql_firewall.rules_changed();
ALTER TABLE sql_firewall.parents ENABLE ALWAYS TRIGGER changed;

-- Register functions.
CREATE FUNCTION sql_firewall_reset()
RETURNS void
AS 'MODULE_PATHNAME'
LANGUAGE C
SET search_path = pg_catalog, pg_temp;

CREATE FUNCTION sql_firewall_rules(IN showtext boolean,
    OUT dbname name,
    OUT rolename name,
    OUT kind text,
    OUT digest bytea,
    OUT status text,
    OUT query text,
    OUT calls bigint
)
RETURNS SETOF record
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT VOLATILE;

CREATE FUNCTION sql_firewall_stat_warning_count()
RETURNS int8
AS 'MODULE_PATHNAME'
LANGUAGE C;

CREATE FUNCTION sql_firewall_stat_error_count()
RETURNS int8
AS 'MODULE_PATHNAME'
LANGUAGE C;

CREATE FUNCTION sql_firewall_stat_reset()
RETURNS void
AS 'MODULE_PATHNAME'
LANGUAGE C;

-- Register a view on the function for ease of use.
CREATE VIEW sql_firewall.sql_firewall_statements AS
  SELECT * FROM sql_firewall_rules(true);

GRANT SELECT ON sql_firewall.sql_firewall_statements TO PUBLIC;

CREATE VIEW sql_firewall.sql_firewall_stat AS
  SELECT sql_firewall_stat_warning_count() AS sql_warning,
         sql_firewall_stat_error_count() AS sql_error;

GRANT SELECT ON sql_firewall.sql_firewall_stat TO PUBLIC;

-- Statements without a rule ('no_rule') and the checks that fired on them,
-- since the start or sql_firewall_stat_reset().  For monitoring.
CREATE FUNCTION sql_firewall_check_counts(
    OUT dbname name,
    OUT rolename name,
    OUT "check" text,
    OUT count bigint
)
RETURNS SETOF record
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT VOLATILE;
REVOKE ALL ON FUNCTION sql_firewall_check_counts() FROM PUBLIC;

CREATE VIEW sql_firewall.sql_firewall_checks AS
  SELECT * FROM sql_firewall_check_counts();

-- The last 100 statements that were blocked, or reported for what a check found.
CREATE FUNCTION sql_firewall_recent(
    OUT at timestamptz,
    OUT dbname name,
    OUT rolename name,
    OUT kind text,
    OUT blocked boolean,
    OUT reason text,
    OUT checks text,
    OUT query text,
    OUT digest bytea
)
RETURNS SETOF record
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT VOLATILE;
REVOKE ALL ON FUNCTION sql_firewall_recent() FROM PUBLIC;

CREATE VIEW sql_firewall.sql_firewall_recent AS
  SELECT * FROM sql_firewall_recent();

-- What is protected.  The mode and blocking checks are those of the session
-- that asks; see sql_firewall.sql_firewall_settings for other roles.
CREATE FUNCTION sql_firewall_status(
    OUT emergency_off boolean,
    OUT mode text,
    OUT blocking_checks text,
    OUT rules_loaded boolean,
    OUT rules_current_at timestamptz,
    OUT approved int,
    OUT refused int,
    OUT unsaved int,
    OUT observed_or_pending int,
    OUT known_objects int,
    OUT known_columns int
)
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT VOLATILE;
REVOKE ALL ON FUNCTION sql_firewall_status() FROM PUBLIC;

CREATE VIEW sql_firewall.sql_firewall_status AS
  SELECT *,
         CASE WHEN emergency_off THEN 'nothing is checked'
              WHEN mode = 'guard' AND blocking_checks IS NULL
              THEN 'guard has no blocking check, so it protects very little'
         END AS warning
  FROM sql_firewall_status();

-- What roles and databases are set to, apart from the server's configuration.
CREATE VIEW sql_firewall.sql_firewall_settings AS
  SELECT d.datname AS dbname, r.rolname AS rolename,
         split_part(c.setting, '=', 1) AS name,
         substr(c.setting, strpos(c.setting, '=') + 1) AS value
  FROM pg_catalog.pg_db_role_setting s
       LEFT JOIN pg_catalog.pg_database d ON d.oid = s.setdatabase
       LEFT JOIN pg_catalog.pg_roles r ON r.oid = s.setrole,
       LATERAL unnest(s.setconfig) AS c(setting)
  WHERE c.setting LIKE 'sql_firewall.%';

-- Query text for the views.  Bytes that can't be converted are shown as \xNN, so
-- that one statement can't make a view fail.
CREATE FUNCTION sql_firewall_text(query bytea, encoding int)
RETURNS text
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT STABLE;

-- Observed reads that a person may approve: seen on 3 days, nothing fired, and
-- nothing about them asks for a closer look.  In a rule set 3 roles must have
-- run them.  Days and roles are weak evidence against an attacker.
CREATE VIEW sql_firewall.candidates AS
  SELECT dbname, rolename, digest, sql_firewall_text(query, encoding) AS query,
         days, roles, uses, first_seen, last_seen
  FROM sql_firewall.statements
  WHERE status = 'observed' AND kind = 0 AND days >= 3
    AND checks = '{}' AND traits = '{}' AND uses_complete
    AND NOT EXISTS (SELECT FROM unnest(uses) u
                    WHERE u NOT LIKE 'select %' AND u NOT LIKE 'function %')
    AND (rolename <> '' OR cardinality(roles) >= 3)
    AND pg_version = current_setting('server_version_num')::int / 10000;

-- Pending statements, candidates and those a check fired on, grouped by what
-- they use and what fired.
-- new_objects would become known to every later statement if they are approved.
CREATE VIEW sql_firewall.review AS
  WITH waiting AS (
    SELECT dbname, rolename, 'pending' AS status, digest, uses, checks, roles,
           first_seen, last_seen,
           sql_firewall_text(query, encoding) AS query
    FROM sql_firewall.statements
    WHERE status = 'pending'
      AND pg_version = current_setting('server_version_num')::int / 10000
    UNION ALL
    SELECT c.dbname, c.rolename, 'candidate', c.digest, c.uses, '{}', c.roles,
           c.first_seen, c.last_seen, c.query
    FROM sql_firewall.candidates c
    UNION ALL
    -- what ran although a check fired: in permissive, what guard would block
    SELECT dbname, rolename, 'observed', digest, uses, checks, roles,
           first_seen, last_seen,
           sql_firewall_text(query, encoding)
    FROM sql_firewall.statements
    WHERE status = 'observed' AND checks <> '{}'
      AND pg_version = current_setting('server_version_num')::int / 10000)
  SELECT w.dbname, w.rolename, w.status, w.uses, w.checks,
         count(*) AS statements,
         (SELECT count(DISTINCT r) FROM waiting x, unnest(x.roles) r
          WHERE x.dbname = w.dbname AND x.rolename = w.rolename
            AND x.status = w.status AND x.uses = w.uses
            AND x.checks = w.checks) AS roles,
         min(w.first_seen) AS first_seen, max(w.last_seen) AS last_seen,
         ARRAY(SELECT u FROM unnest(w.uses) u
               WHERE NOT EXISTS (SELECT FROM sql_firewall.objects o
                                 WHERE o.dbname = w.dbname
                                   AND o.rolename = w.rolename
                                   AND o.action || ' ' || o.name = u)) AS new_objects,
         (array_agg(w.query ORDER BY w.last_seen DESC))[1] AS example,
         array_agg(w.digest) AS digests
  FROM waiting w
  GROUP BY w.dbname, w.rolename, w.status, w.uses, w.checks;

-- Templates: what the approved rules of an owner and base amount to.  They allow
-- only in enforcing, on tables whose objects row has templates set.
CREATE FUNCTION sql_firewall_templates(
    OUT dbname name,
    OUT rolename name,
    OUT base bytea,
    OUT rules int,
    OUT shared_filters int,
    OUT core bytea[],
    OUT confirmations int,
    OUT confirmed_on date,
    OUT state text,
    OUT parent_possible boolean,
    OUT digests bytea[]
)
RETURNS SETOF record
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT VOLATILE;
REVOKE ALL ON FUNCTION sql_firewall_templates() FROM PUBLIC;

-- With an approved statement as an example, and how many unapproved ones of the
-- same base were seen, which tells whether a confirmed template is used.
CREATE VIEW sql_firewall.templates AS
  SELECT t.*,
         (SELECT sql_firewall_text(s.query, s.encoding)
          FROM sql_firewall.statements s
          WHERE s.dbname = t.dbname AND s.rolename = t.rolename
            AND s.base = t.base AND s.status = 'approved' LIMIT 1) AS example,
         (SELECT count(*) FROM sql_firewall.statements s
          WHERE s.dbname = t.dbname AND s.rolename = t.rolename
            AND s.base = t.base AND s.status = 'observed') AS observed
  FROM sql_firewall_templates() t;

-- core is the one the person looked at; it must still be the shared one.
CREATE FUNCTION sql_firewall_approve_parent(dbname name, rolename name, base bytea,
    core bytea[])
RETURNS boolean
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT
SET search_path = pg_catalog, pg_temp;
REVOKE ALL ON FUNCTION sql_firewall_approve_parent(name, name, bytea, bytea[]) FROM PUBLIC;

-- Manage single rules.
CREATE FUNCTION sql_firewall_approve(dbname name, rolename name, digest bytea)
RETURNS boolean
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT
SET search_path = pg_catalog, pg_temp;

CREATE FUNCTION sql_firewall_refuse(dbname name, rolename name, digest bytea)
RETURNS boolean
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT
SET search_path = pg_catalog, pg_temp;

CREATE FUNCTION sql_firewall_delete(dbname name, rolename name, digest bytea)
RETURNS boolean
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT
SET search_path = pg_catalog, pg_temp;

-- One decision for a group of them.  Each returns how many changed.
CREATE FUNCTION sql_firewall_approve_all(dbname name, rolename name, digests bytea[])
RETURNS bigint
LANGUAGE sql STRICT
BEGIN ATOMIC
  SELECT count(*) FILTER (WHERE sql_firewall_approve($1, $2, d.digest))
  FROM unnest($3) AS d(digest);
END;

CREATE FUNCTION sql_firewall_refuse_all(dbname name, rolename name, digests bytea[])
RETURNS bigint
LANGUAGE sql STRICT
BEGIN ATOMIC
  SELECT count(*) FILTER (WHERE sql_firewall_refuse($1, $2, d.digest))
  FROM unnest($3) AS d(digest);
END;

-- Don't want this to be available to non-superusers.
REVOKE ALL ON FUNCTION sql_firewall_reset() FROM PUBLIC;
REVOKE ALL ON FUNCTION sql_firewall_stat_reset() FROM PUBLIC;
REVOKE ALL ON FUNCTION sql_firewall_approve(name, name, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION sql_firewall_refuse(name, name, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION sql_firewall_delete(name, name, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION sql_firewall_approve_all(name, name, bytea[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION sql_firewall_refuse_all(name, name, bytea[]) FROM PUBLIC;
