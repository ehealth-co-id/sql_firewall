#!/bin/sh
# Integration tests.  Needs an installed sql_firewall and a non-root user.
set -u
PATH="$(pg_config --bindir):$PATH"
export PGDATA=/tmp/fwdata PGHOST=/tmp PGDATABASE=postgres
failures=0

sql() { psql -X -q -At -v ON_ERROR_STOP=1 "$@" 2>&1; }
ok() { printf 'ok   %s\n' "$1"; }
not_ok() { printf 'FAIL %s\n     %s\n' "$1" "$2"; failures=$((failures + 1)); }
allowed() {	# name, psql args...
	name=$1; shift
	if out=$(sql "$@") && ! echo "$out" | grep -q 'Prohibited'; then ok "$name"; else not_ok "$name" "$out"; fi
}
blocked() {
	name=$1; shift
	if out=$(sql "$@"); then not_ok "$name" "was allowed: $out"
	elif echo "$out" | grep -q 'Prohibited SQL statement'; then ok "$name"
	else not_ok "$name" "$out"; fi
}
equals() { if [ "$2" = "$3" ]; then ok "$1"; else not_ok "$1" "expected '$3', got '$2'"; fi; }
mode() {
	echo "sql_firewall.firewall = '$1'" > "$PGDATA/mode.conf"
	pg_ctl reload -s
	sleep 1
}
restart() { pg_ctl restart -s -w -l /tmp/server.log -m fast; }

initdb -A trust >/dev/null
cat >> "$PGDATA/postgresql.conf" <<CONF
shared_preload_libraries = 'sql_firewall'
unix_socket_directories = '/tmp'
listen_addresses = ''
include = 'mode.conf'
CONF
echo "sql_firewall.firewall = 'disabled'" > "$PGDATA/mode.conf"
pg_ctl start -s -w -l /tmp/server.log || { cat /tmp/server.log; exit 1; }

sql <<SQL || exit 1
CREATE EXTENSION sql_firewall;
CREATE USER app;
CREATE TABLE public_data (id int, v text);
CREATE TABLE secrets (id int, v text);
CREATE TABLE empty_table (id int);
CREATE SEQUENCE args;
GRANT USAGE ON SEQUENCE args TO app;
CREATE SCHEMA other;
CREATE TABLE other.public_data (id int, v text);
CREATE TABLE parted (id int, v text) PARTITION BY RANGE (id);
CREATE TABLE parted1 PARTITION OF parted FOR VALUES FROM (0) TO (10);
CREATE TABLE parted2 PARTITION OF parted FOR VALUES FROM (10) TO (20);
CREATE FUNCTION nested() RETURNS bigint LANGUAGE plpgsql AS
  'BEGIN RETURN (SELECT count(*) FROM public_data); END';
CREATE TABLE ddl_command (command text);
INSERT INTO ddl_command VALUES ('SHOW work_mem');
CREATE FUNCTION ddl() RETURNS void LANGUAGE plpgsql AS
  'BEGIN EXECUTE (SELECT command FROM ddl_command); END';
CREATE FUNCTION atomic_count() RETURNS bigint LANGUAGE sql
BEGIN ATOMIC
  SELECT count(*) FROM public_data;
END;
INSERT INTO public_data VALUES (1, 'a');
INSERT INTO secrets VALUES (1, 's');
GRANT ALL ON ALL TABLES IN SCHEMA public, other TO app;
GRANT USAGE ON SCHEMA other TO app;
GRANT CREATE ON SCHEMA public TO app;
SQL

mode learning
allowed 'learn: select' -U app -c 'SELECT v FROM public_data WHERE id = 1'
allowed 'learn: alias' -U app -c 'SELECT * FROM public_data t'
allowed 'learn: join with aliases' -U app -c 'SELECT t.v FROM public_data t, secrets u'
allowed 'learn: no constants' -U app -c 'SELECT v FROM public_data'
allowed 'learn: partitioned' -U app -c 'SELECT v FROM parted WHERE id = 1'
allowed 'learn: nested' -U app -c 'SELECT nested()'
allowed 'learn: SQL-body function' -U app -c 'SELECT atomic_count()'
allowed 'learn: utility' -U app -c 'SHOW server_version'
allowed 'learn: create table as' -U app -c 'CREATE TEMP TABLE copy1 AS SELECT * FROM public_data'
allowed 'learn: transaction' -U app -c 'BEGIN' -c 'ROLLBACK'
allowed 'learn: function running ddl' -U app -c 'SELECT ddl()'
# prepare_and_run PLAN_MODE VALUE
prepare_and_run() {
	sql -U app -c "SET plan_cache_mode = force_${1}_plan" \
		-c 'PREPARE p(int) AS SELECT v FROM parted WHERE id = $1' -c "EXECUTE p($2)"
}
prepare_and_run custom 1 >/dev/null
with_argument() {	# argument
	sql -U app -c 'PREPARE a(bigint) AS SELECT $1' -c "EXECUTE a($1)"
}
with_argument 1 >/dev/null
sql -U app -c 'SET plan_cache_mode = force_generic_plan' >/dev/null

mode enforcing
allowed 'enforce: learned select, other constant' -U app -c 'SELECT v FROM public_data WHERE id = 99'
allowed 'enforce: learned nested' -U app -c 'SELECT nested()'
allowed 'enforce: learned SQL-body function' -U app -c 'SELECT atomic_count()'
allowed 'enforce: learned utility' -U app -c 'SHOW server_version'
allowed 'enforce: learned create table as' -U app -c 'CREATE TEMP TABLE copy1 AS SELECT * FROM public_data'
allowed 'enforce: other partition' -U app -c 'SELECT v FROM parted WHERE id = 15'
for plan in custom generic; do
	if out=$(prepare_and_run $plan 15); then ok "enforce: prepared, $plan plan"
	else not_ok "enforce: prepared, $plan plan" "$out"; fi
done
equals 'enforce: EXECUTE with a constant' "$(with_argument 7)" 7
out=$(with_argument "nextval('args')")
case $out in *'Prohibited SQL statement'*) ok 'enforce: EXECUTE with a function call' ;;
	*) not_ok 'enforce: EXECUTE with a function call' "$out" ;; esac
equals 'rejected SQL is logged' "$(grep -c 'EXECUTE a(nextval(?))' /tmp/server.log | head -c 1)" 1
blocked 'enforce: unknown column' -U app -c 'SELECT id FROM public_data'
blocked 'enforce: tautology' -U app -c 'SELECT v FROM public_data WHERE id = 1 OR 1 = 1'
blocked 'enforce: same alias, other table' -U app -c 'SELECT * FROM secrets t'
blocked 'enforce: swapped aliases' -U app -c 'SELECT t.v FROM secrets t, public_data u'
blocked 'enforce: same name, other schema' -U app -c 'SELECT v FROM other.public_data'
blocked 'enforce: unlearned utility' -U app -c 'DROP TABLE empty_table'
allowed 'enforce: learned ddl inside function' -U app -c 'SELECT ddl()'
mode disabled
sql -c "UPDATE ddl_command SET command = 'SHOW port'" >/dev/null
mode enforcing
blocked 'enforce: unlearned ddl inside function' -U app -c 'SELECT ddl()'
blocked 'enforce: other user' -c 'SELECT v FROM public_data'
out=$(sql -U app -c 'SELECT v FROM secrets')
case $out in *Prohibited*) equals 'blocked before any row is sent' "$(echo "$out" | grep -cx s)" 0 ;;
	*) not_ok 'blocked before any row is sent' "$out" ;; esac
blocked 'enforce: COPY out' -U app -c 'COPY secrets TO STDOUT'
# Only a superuser can turn it off, for example per role.
mode disabled
sql -c 'ALTER ROLE app SET compute_query_id = off' >/dev/null
mode enforcing
allowed 'enforce: works without compute_query_id' -U app -c 'SELECT v FROM public_data WHERE id = 1'
mode disabled
sql -c 'ALTER ROLE app RESET compute_query_id' >/dev/null

mode permissive
out=$(sql -U app -c 'SELECT * FROM secrets WHERE id = 1')
equals 'permissive: one warning and the row' "$(echo "$out" | grep -c 'WARNING') $(echo "$out" | grep -cx '1|s')" '1 1'

mode disabled
equals 'sequence never advanced' "$(sql -c 'SELECT is_called FROM args')" f
equals 'error counter counts' "$(sql -c 'SELECT sql_error > 5, sql_warning FROM sql_firewall.sql_firewall_stat')" 't|1'
equals 'kind is text' "$(sql -c "SELECT string_agg(DISTINCT kind, ',' ORDER BY kind) FROM sql_firewall.sql_firewall_statements")" 'query,utility'
PGOPTIONS='-c sql_firewall.log_decisions=on -c sql_firewall.firewall=permissive' sql -c 'SELECT v FROM public_data WHERE id = 5' >/dev/null
if grep -Eq 'sql_firewall decision: (allowed|no rule), query, digest [0-9a-f]{64}: SELECT v FROM public_data WHERE id = \?' /tmp/server.log
then ok 'decisions are logged on request'; else not_ok 'decisions are logged on request' 'no line'; fi
equals 'constants are hidden' \
	"$(sql -c "SELECT query FROM sql_firewall.sql_firewall_statements WHERE status = 'approved' AND query LIKE 'SELECT v FROM public_data WHERE%'")" \
	'SELECT v FROM public_data WHERE id = ?'

# Storage and administration.
# rule STATUS QUERY: the number of rules of app with that status and text
rule() { sql -c "SELECT count(*) FROM sql_firewall.sql_firewall_statements WHERE rolename = 'app' AND status = '$1' AND query = '$2'"; }
# change approve|delete QUERY
change() { sql -c "SELECT sql_firewall_$1(dbname, rolename, digest) FROM sql_firewall.sql_firewall_statements WHERE rolename = 'app' AND query = '$2'"; }
kill_cluster() {	# data directory: every server process at once
	pm=$(head -n 1 "$1/postmaster.pid")
	kill -9 "$pm" $(cat "/proc/$pm/task/$pm/children")
	sleep 2
}
start() { pg_ctl start -s -w -l /tmp/server.log || { tail -20 /tmp/server.log; exit 1; }; }

sql -c 'CREATE TABLE private (id int)' >/dev/null
mode learning
sql -U app -c 'SELECT id FROM private' >/dev/null
equals 'no rule for a statement without privilege' "$(rule approved 'SELECT id FROM private')$(rule pending 'SELECT id FROM private')" 00
sql -U app -c 'VACUUM public_data' >/dev/null
equals 'learned after its transaction ended' "$(rule approved 'VACUUM public_data')" 1

mode enforcing
q='SELECT id FROM public_data ORDER BY v'
blocked 'approve: blocked before' -U app -c "$q"
mode disabled
equals 'approve: a rejection is pending' "$(rule pending "$q")" 1
if grep -q 'To allow it: SELECT sql_firewall_approve' /tmp/server.log; then ok 'approve: the log says how'
else not_ok 'approve: the log says how' 'no hint in the server log'; fi
equals 'approve' "$(change approve "$q")" t
equals 'approve: again' "$(change approve "$q")" f
mode enforcing
allowed 'approve: allowed after' -U app -c "$q"
out=$(sql -U app -c "SELECT sql_firewall_reset()")
case $out in *'Prohibited'*|*'permission denied'*) ok 'admin: not for other users' ;; *) not_ok 'admin: not for other users' "$out" ;; esac

# Modes per role, and the way back in for a superuser.
blocked 'modes: superuser without a rule' -c 'SHOW work_mem'
allowed 'modes: superuser connection override' -c 'SELECT 1' "dbname=postgres options='-c sql_firewall.firewall=disabled'"
export PGOPTIONS='-c sql_firewall.firewall=disabled'
sql -c "ALTER ROLE app SET sql_firewall.firewall = 'disabled'" >/dev/null
unset PGOPTIONS
allowed 'modes: per role' -U app -c 'SELECT count(*) FROM secrets'
export PGOPTIONS='-c sql_firewall.firewall=disabled'
sql -c 'ALTER ROLE app RESET sql_firewall.firewall' >/dev/null
unset PGOPTIONS
out=$(PGOPTIONS='-c sql_firewall.firewall=disabled' sql -U app -c 'SELECT 1')
case $out in *'permission denied'*) ok 'modes: only superusers choose' ;; *) not_ok 'modes: only superusers choose' "$out" ;; esac

mode enforcing
restart
allowed 'rules survive restart' -U app -c "$q"
kill_cluster "$PGDATA"
start
allowed 'rules survive a crash' -U app -c "$q"

mode disabled
equals 'delete' "$(change delete "$q")" t
kill_cluster "$PGDATA"
start
equals 'a deletion survives a crash' "$(rule approved "$q")" 0

# Crash between the WAL record and the rename, with a checkpoint running.
mode enforcing
sql -U app -c "$q" >/dev/null
mode disabled
touch "$PGDATA/sql_firewall/rules.stall"
change approve "$q" >/dev/null &
sleep 1
if timeout 2 psql -X -q -c CHECKPOINT; then not_ok 'checkpoint waits for a change' 'it finished'
else ok 'checkpoint waits for a change'; fi
kill_cluster "$PGDATA"
wait
rm "$PGDATA/sql_firewall/rules.stall"
start
equals 'the change survives that crash' "$(rule approved "$q")" 1

# A damaged file is kept aside and nothing from it is used.
pg_ctl stop -s -m fast
cp "$PGDATA/sql_firewall/rules" /tmp/rules.good
printf 'x' >>"$PGDATA/sql_firewall/rules"
start
equals 'damaged file: no rules' "$(sql -c 'SELECT count(*) FROM sql_firewall.sql_firewall_statements')" 0
if [ -f "$PGDATA/sql_firewall/rules.bad" ] && grep -q 'cannot use rule file.*checksum' /tmp/server.log
then ok 'damaged file: kept and reported'; else not_ok 'damaged file: kept and reported' "$(ls "$PGDATA/sql_firewall")"; fi
pg_ctl stop -s -m fast
cp /tmp/rules.good "$PGDATA/sql_firewall/rules"
start

# A standby gets the rules through WAL.
standby=/tmp/fwstandby
pg_basebackup -D "$standby" -R
standby_start() { pg_ctl -D "$standby" -o '-p 5433' start -s -w -l /tmp/standby.log || { tail -20 /tmp/standby.log; exit 1; }; }
echo "sql_firewall.firewall = 'enforcing'" > "$standby/mode.conf"
standby_start
on_standby() { sql -p 5433 "$@"; }
# until_standby allowed|blocked: wait for app's $q to behave so there
until_standby() {
	for _ in $(seq 1 100); do
		if on_standby -U app -c "$q" >/dev/null 2>&1; then got=allowed; else got=blocked; fi
		[ $got = "$1" ] && break
		sleep 0.2
	done
	equals "$2" "$got" "$1"
}
until_standby allowed 'standby: copied rules'
equals 'delete on the primary' "$(change delete "$q")" t
until_standby blocked 'standby: deletion arrives'
q2='SELECT v FROM public_data ORDER BY id'
mode enforcing
sql -U app -c "$q2" >/dev/null
mode disabled
change approve "$q2" >/dev/null
q=$q2
until_standby allowed 'standby: approval arrives'
pg_ctl -D "$standby" stop -s -m fast
standby_start
until_standby allowed 'standby: rules after restart'
kill_cluster "$standby"
standby_start
until_standby allowed 'standby: rules after a crash'
export PGOPTIONS='-c sql_firewall.firewall=disabled'
out=$(on_standby -c 'SELECT sql_firewall_reset()')
case $out in *'on a standby'*) ok 'standby: changes refused' ;; *) not_ok 'standby: changes refused' "$out" ;; esac
unset PGOPTIONS
# A change the standby cannot read may have removed rules: it keeps none.
touch "$PGDATA/sql_firewall/rules.garble"
q4='SELECT id, id FROM public_data'
mode enforcing
sql -U app -c "$q4" >/dev/null
mode disabled
change approve "$q4" >/dev/null
rm "$PGDATA/sql_firewall/rules.garble"
until_standby blocked 'standby: unreadable change discards the rules'
if [ -f "$standby/sql_firewall/rules.bad" ] && grep -q 'discards all rules.*checksum' /tmp/standby.log
then ok 'standby: discarded rules are kept aside and reported'
else not_ok 'standby: discarded rules are kept aside and reported' "$(ls "$standby/sql_firewall")"; fi
pg_ctl -D "$standby" stop -s -m fast
standby_start
until_standby blocked 'standby: discarded rules stay gone'
change delete "$q4" >/dev/null
until_standby allowed 'standby: the next change restores them'
q3='SELECT v, id FROM public_data'
on_standby -U app -c "$q3" >/dev/null
pg_ctl -D "$standby" promote -s -w
export PGOPTIONS='-c sql_firewall.firewall=disabled'
equals 'promoted standby: approve' "$(on_standby -c "SELECT sql_firewall_approve(dbname, rolename, digest) FROM sql_firewall.sql_firewall_statements WHERE query = '$q3'")" t
unset PGOPTIONS
allowed 'promoted standby: approved rule works' -p 5433 -U app -c "$q3"
pg_ctl -D "$standby" stop -s -m fast

mode disabled
sql -c 'SELECT sql_firewall_reset()' >/dev/null
equals 'reset' "$(sql -c 'SELECT count(*) FROM sql_firewall.sql_firewall_statements')" 0

# Identity: what one rule does and does not cover.
mode disabled
sql <<'SQL' >/dev/null || exit 1
SELECT sql_firewall_reset();
CREATE TABLE items (id int, v text);
CREATE TABLE other.items (id int, v text);
CREATE SEQUENCE a; CREATE SEQUENCE b;
CREATE VIEW items_view AS SELECT v FROM items;
GRANT ALL ON items, other.items, items_view TO app;
GRANT USAGE ON SEQUENCE a, b TO app;
GRANT pg_read_server_files TO app;
GRANT EXECUTE ON FUNCTION pg_read_file(text) TO app;
SQL
# learn_then_check NAME allowed|blocked LEARNED CHECKED
checks=$(mktemp)
pair() { printf '%s|%s|%s|%s\n' "$1" "$2" "$3" "$4" >>"$checks"; }
pair 'constant'            allowed 'SELECT v FROM items WHERE id = 1'            'SELECT v FROM items WHERE id = 2'
pair 'alias'               allowed 'SELECT v FROM items WHERE id = 1'            'select t.v as x from items t where t.id = 3'
pair 'operand order'       allowed "SELECT v FROM items WHERE id = 1 AND v = 'x'" "SELECT v FROM items WHERE v = 'y' AND id = 2"
pair 'IN list length'      allowed 'SELECT v FROM items WHERE id IN (1,2)'       'SELECT v FROM items WHERE id IN (1,2,3,4)'
pair 'VALUES rows'         allowed "INSERT INTO items VALUES (1,'a'),(2,'b')"    "INSERT INTO items VALUES (3,'c'),(4,'d'),(5,'e')"
pair 'LIMIT value'         allowed 'SELECT v FROM items LIMIT 1'                 'SELECT v FROM items LIMIT 1000000'
pair 'tautology'           blocked 'SELECT v FROM items WHERE id = 7'            'SELECT v FROM items WHERE id = 7 OR 1 = 1'
pair 'boolean constant'    blocked 'SELECT v FROM items WHERE true'              'SELECT v FROM items WHERE false'
pair 'ORDER BY position'   blocked 'SELECT id, v FROM items ORDER BY 1'          'SELECT id, v FROM items ORDER BY 2'
pair 'sort direction'      blocked 'SELECT v FROM items ORDER BY id'             'SELECT v FROM items ORDER BY id DESC'
pair 'regclass constant'   blocked "SELECT nextval('a')"                         "SELECT nextval('b')"
pair 'sensitive call'      blocked "SELECT pg_read_file('PG_VERSION')"           "SELECT pg_read_file('postgresql.conf')"
pair 'VALUES bypass'       blocked "SELECT pg_read_file(f) FROM (VALUES ('PG_VERSION')) x(f)" "SELECT pg_read_file(f) FROM (VALUES ('postgresql.conf')) x(f)"
pair 'text to regclass'    blocked "SELECT 'a'::text::regclass"                  "SELECT 'b'::text::regclass"
pair 'set_config'          blocked "SELECT set_config('app.user', '1', false)"   "SELECT set_config('app.user', '2', false)"
pair 'other schema'        blocked 'SELECT id FROM items'                        'SELECT id FROM other.items'
pair 'view'                blocked 'SELECT v FROM items_view'                    'SELECT v FROM items'
pair 'SET application_name' allowed "SET application_name = 'a1'"                "SET application_name = 'a2'"
pair 'SET value'           blocked "SET work_mem = '1MB'"                        "SET work_mem = '2MB'"
pair 'SET ROLE'            blocked 'SET ROLE app'                                'SET ROLE postgres'
pair 'utility spacing'     allowed 'SHOW server_version'                         'show  /* x */ SERVER_VERSION'
pair 'savepoint name'      allowed 'BEGIN; SAVEPOINT s1; ROLLBACK'               'BEGIN; SAVEPOINT s2; ROLLBACK'
pair 'EXPLAIN constant'    allowed 'EXPLAIN SELECT v FROM items WHERE id = 1'    'EXPLAIN SELECT v FROM items WHERE id = 9'
pair 'EXPLAIN options'     blocked 'EXPLAIN SELECT v FROM items'                 'EXPLAIN ANALYZE SELECT v FROM items'
pair 'cursor name'         allowed 'BEGIN; DECLARE c1 CURSOR FOR SELECT v FROM items WHERE id = 1; FETCH ALL IN c1; COMMIT' 'BEGIN; DECLARE c1 CURSOR FOR SELECT v FROM items WHERE id = 2; FETCH ALL IN c1; COMMIT'
pair 'temp table'          allowed 'CREATE TEMP TABLE tt (id int); SELECT * FROM tt' 'CREATE TEMP TABLE tt (id int); SELECT * FROM tt'
pair 'MERGE'               allowed 'MERGE INTO items t USING other.items s ON t.id = s.id WHEN MATCHED THEN UPDATE SET v = s.v WHEN NOT MATCHED THEN INSERT VALUES (s.id, s.v)' 'MERGE INTO items x USING other.items y ON x.id = y.id WHEN MATCHED THEN UPDATE SET v = y.v WHEN NOT MATCHED THEN INSERT VALUES (y.id, y.v)'
pair 'updated column'      blocked 'UPDATE items SET v = v WHERE id = 1'         'UPDATE items SET id = id WHERE id = 1'
pair 'CTE and window'      allowed 'WITH q AS (SELECT id, v FROM items WHERE id > 0) SELECT id, count(*) OVER (PARTITION BY v ORDER BY id) FROM q UNION SELECT 1, 2 GROUP BY 1, 2' 'WITH r AS (SELECT id, v FROM items WHERE id > 5) SELECT id, count(*) OVER (PARTITION BY v ORDER BY id) FROM r UNION SELECT 3, 4 GROUP BY 1, 2'
# each statement of a batch is sent on its own, so that all are checked
run_batch() {
	printf '%s\n' "$1" | sed 's/; /;\n/g' | psql -X -q -At -U app -v ON_ERROR_STOP=1 2>&1
}
mode learning
while IFS='|' read -r name want learned checked; do
	out=$(run_batch "$learned") || not_ok "identity, learn: $name" "$out"
done <"$checks"
mode enforcing
while IFS='|' read -r name want learned checked; do
	if out=$(run_batch "$checked"); then got=allowed
	elif echo "$out" | grep -q 'Prohibited'; then got=blocked
	else got=$out; fi
	equals "identity: $name" "$got" "$want"
done <"$checks"
blocked 'identity: changed search_path' -U app -c 'SET search_path = other' -c 'SELECT v FROM items WHERE id = 1'
mode disabled
sql -c 'ALTER ROLE app SET search_path = other' >/dev/null
mode enforcing
blocked 'identity: same text, other search_path' -U app -c 'SELECT v FROM items WHERE id = 1'
mode disabled
sql -c 'ALTER ROLE app RESET search_path' >/dev/null
# A session that planned while the firewall was off must be planned again.
open_session=$( {
	echo 'PREPARE o AS SELECT v FROM items WHERE id = 1;'
	echo 'SET plan_cache_mode = force_generic_plan;'
	echo 'EXECUTE o;'
	echo "\\! echo \"sql_firewall.firewall = 'enforcing'\" > $PGDATA/mode.conf; pg_ctl reload -s; sleep 1"
	echo 'SELECT 1 AS tick;'
	echo 'EXECUTE o;'
} | psql -X -q -At -U app 2>&1 )
# only the unlearned statement in between is rejected
equals 'plan made while disabled' "$(echo "$open_session" | grep -c 'Prohibited') $(echo "$open_session" | grep -c 'fingerprint')" '1 0'


# PostgreSQL's own temporary names differ between sessions and views.
mode disabled
make_view='CREATE MATERIALIZED VIEW mv AS SELECT id, v FROM public_data'
sql -c "$make_view" -c 'CREATE UNIQUE INDEX ON mv (id)' \
	-c 'CREATE TABLE pg_temp_5 (id int)' -c 'CREATE TABLE pg_temp_6 (id int)' >/dev/null
refresh='REFRESH MATERIALIZED VIEW CONCURRENTLY mv'
mode learning
sql -c "$refresh" -c 'SELECT id FROM pg_temp_5' >/dev/null
mode enforcing
allowed 'refresh concurrently: again' -c "$refresh"
export PGOPTIONS='-c sql_firewall.firewall=disabled'
sql -c 'DROP MATERIALIZED VIEW mv' -c "$make_view" -c 'CREATE UNIQUE INDEX ON mv (id)' >/dev/null
unset PGOPTIONS
allowed 'refresh concurrently: recreated view' -c "$refresh"
blocked 'a table of your own with such a name is not merged' -c 'SELECT id FROM pg_temp_6'

# The function deny list holds in learning mode too.
mode disabled
sql <<'SQL' >/dev/null || exit 1
CREATE FUNCTION d_sql() RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT 41';
CREATE FUNCTION d_set() RETURNS SETOF int LANGUAGE sql STABLE AS 'SELECT 42';
CREATE FUNCTION d_wrapper() RETURNS text LANGUAGE plpgsql AS $$BEGIN RETURN pg_read_file('PG_VERSION'); END$$;
CREATE FUNCTION d_trigger() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN new; END$$;
CREATE TABLE d_table (id int);
CREATE TRIGGER d BEFORE INSERT ON d_table FOR EACH ROW EXECUTE FUNCTION d_trigger();
CREATE VIEW d_view AS SELECT d_sql() AS x;
GRANT ALL ON d_table, d_view TO app;
ALTER ROLE app SET sql_firewall.denied_functions = 'pg_read_file, public.d_sql, d_set, d_trigger, lo_creat, lo_open';
SQL
mode learning
denied() {	# name, psql args...
	name=$1; shift
	if out=$(sql -U app "$@"); then not_ok "deny: $name" "was allowed: $out"
	elif echo "$out" | grep -q 'Prohibited function call'; then ok "deny: $name"
	else not_ok "deny: $name" "$out"; fi
}
denied 'built-in' -c "SELECT length(pg_read_file('PG_VERSION'))"
denied 'inside a function' -c 'SELECT d_wrapper()'
denied 'inlined SQL function' -c 'SELECT d_sql()'
denied 'inlined set function' -c 'SELECT * FROM d_set()'
denied 'through a view' -c 'SELECT x FROM d_view'
denied 'trigger function' -c 'INSERT INTO d_table VALUES (1)'
echo hi >/tmp/large
if out=$(sql -U app -c '\lo_import /tmp/large'); then not_ok 'deny: fast-path call' "$out"; else ok 'deny: fast-path call'; fi
# A call inside a function is only seen once the statement runs, so only the
# statements that name a denied function themselves stay unlearned.
equals 'deny: a denied statement is not learned' "$(rule approved 'SELECT length(pg_read_file(?))')$(rule approved 'SELECT * FROM d_set()')" 00
if grep -q 'Function pg_catalog.pg_read_file(pg_catalog.text) ([0-9]*) is in sql_firewall.denied_functions for role "app"' /tmp/server.log
then ok 'deny: the log names the function and role'; else not_ok 'deny: the log names the function and role' 'not found'; fi
allowed 'deny: superuser is not listed' -c "SELECT pg_read_file('PG_VERSION')"
out=$(sql -U app -c "SET sql_firewall.denied_functions = ''")
case $out in *'permission denied'*) ok 'deny: only superusers change the list' ;; *) not_ok 'deny: only superusers change the list' "$out" ;; esac
# A plan that inlined the function before it was listed must be made again.
out=$(sql -c 'PREPARE d AS SELECT * FROM d_set()' -c 'SET plan_cache_mode = force_generic_plan' \
	-c 'EXECUTE d' -c "SET sql_firewall.denied_functions = 'd_set'" -c 'EXECUTE d')
case $out in *'42'*'Prohibited function call'*) ok 'deny: cached plan' ;; *) not_ok 'deny: cached plan' "$out" ;; esac
out=$(sql -c "SET sql_firewall.denied_functions = 'a, \"\"'")
case $out in *'invalid value'*) ok 'deny: an empty name is refused' ;; *) not_ok 'deny: an empty name is refused' "$out" ;; esac
out=$(sql -c 'BEGIN' -c "SET sql_firewall.denied_functions = 'md5'" -c 'ROLLBACK' -c 'SELECT length(md5($$x$$))' \
	-c "SET sql_firewall.denied_functions = 'md5'" -c 'SELECT length(md5($$x$$))')
case $out in *'32'*'Prohibited function call'*) ok 'deny: list follows rollback' ;; *) not_ok 'deny: list follows rollback' "$out" ;; esac
mode permissive
out=$(sql -U app -c 'INSERT INTO d_table SELECT generate_series(1, 5)')
equals 'deny: permissive warns once' "$(echo "$out" | grep -c 'Prohibited function call')" 1
mode disabled
allowed 'deny: off when disabled' -U app -c "SELECT pg_read_file('PG_VERSION')"

pg_ctl stop -s -m fast

# Without preload the functions must report an error, not crash.
sed -i "/^shared_preload_libraries = 'sql_firewall'/d" "$PGDATA/postgresql.conf"
sed -i '/^include = /d' "$PGDATA/postgresql.conf"
pg_ctl start -s -w -l /tmp/server.log
out=$(sql -c 'SELECT sql_firewall_stat_error_count()')
case $out in *shared_preload_libraries*) ok 'no preload: clean error' ;; *) not_ok 'no preload: clean error' "$out" ;; esac
pg_ctl stop -s -m fast

if [ "$failures" -ne 0 ]; then echo "$failures failed"; grep -E 'PANIC|TRAP|terminated by' /tmp/server.log; exit 1; fi
echo 'all passed'
