CREATE TABLE rules (key text PRIMARY KEY);
SELECT pg_catalog.pg_extension_config_dump('rules', '');

CREATE FUNCTION changed() RETURNS trigger LANGUAGE C AS 'MODULE_PATHNAME', 'fwtable_changed';
CREATE TRIGGER changed AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON rules
	FOR EACH STATEMENT EXECUTE FUNCTION changed();

-- stand-ins for the hooks: learn a rule, and check one
CREATE FUNCTION learn(text) RETURNS boolean STRICT LANGUAGE C AS 'MODULE_PATHNAME', 'fwtable_learn';
CREATE FUNCTION allowed(text) RETURNS text STRICT LANGUAGE C AS 'MODULE_PATHNAME', 'fwtable_allowed';
GRANT USAGE ON SCHEMA fwtable TO PUBLIC;
