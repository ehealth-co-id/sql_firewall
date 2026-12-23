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
    uses_complete boolean NOT NULL DEFAULT true,    -- false if cut short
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
    first_used date NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    columns_changed date NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    PRIMARY KEY (dbname, rolename, action, name)
);
SELECT pg_catalog.pg_extension_config_dump('sql_firewall.objects', '');
CREATE TRIGGER changed
    AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON sql_firewall.objects
    FOR EACH STATEMENT EXECUTE FUNCTION sql_firewall.rules_changed();
ALTER TABLE sql_firewall.objects ENABLE ALWAYS TRIGGER changed;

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

-- Don't want this to be available to non-superusers.
REVOKE ALL ON FUNCTION sql_firewall_reset() FROM PUBLIC;
REVOKE ALL ON FUNCTION sql_firewall_stat_reset() FROM PUBLIC;
REVOKE ALL ON FUNCTION sql_firewall_approve(name, name, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION sql_firewall_refuse(name, name, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION sql_firewall_delete(name, name, bytea) FROM PUBLIC;
