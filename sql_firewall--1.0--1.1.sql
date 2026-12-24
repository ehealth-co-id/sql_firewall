/* sql_firewall--1.0--1.1.sql */

-- complain if script is sourced in psql, rather than via ALTER EXTENSION
\echo Use "ALTER EXTENSION sql_firewall UPDATE" to load this file. \quit

-- The statement's tree, from which more can be derived later; see fwtree.h.
-- NULL until the statement is next planned, empty if it is to have none.
ALTER TABLE sql_firewall.statements ADD COLUMN tree bytea;

-- Filling in a tree changes no rule, so it must not make them load again.
DROP TRIGGER updated ON sql_firewall.statements;
CREATE TRIGGER updated
    AFTER UPDATE OF dbname, rolename, kind, digest, fingerprint_version,
        encoding, query, status, checks, traits, base, filters, decided_at
    ON sql_firewall.statements FOR EACH ROW
    WHEN (OLD.status IN ('approved', 'refused') OR
          NEW.status IN ('approved', 'refused'))
    EXECUTE FUNCTION sql_firewall.rules_changed();
ALTER TABLE sql_firewall.statements ENABLE ALWAYS TRIGGER updated;

-- 1.1 computes other digests, so what 1.0 learned is learned again.  Its
-- approved and refused rows stay, ignored, for going back to 1.0.  What it only
-- observed or blocked could never be approved again, but would still be listed.
DELETE FROM sql_firewall.statements
 WHERE fingerprint_version < 3 AND status IN ('observed', 'pending');
