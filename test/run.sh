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
blocked 'enforce: compute_query_id off' -U app -c 'SELECT v FROM public_data WHERE id = 1'
mode disabled
sql -c 'ALTER ROLE app RESET compute_query_id' >/dev/null
mode enforcing
if grep -q 'compute_query_id is off' /tmp/server.log; then ok 'reason is logged'
else not_ok 'reason is logged' 'not in server log'; fi

mode permissive
out=$(sql -U app -c 'SELECT * FROM secrets WHERE id = 1')
equals 'permissive: one warning and the row' "$(echo "$out" | grep -c 'WARNING') $(echo "$out" | grep -cx '1|s')" '1 1'

mode disabled
equals 'sequence never advanced' "$(sql -c 'SELECT is_called FROM args')" f
equals 'error counter counts' "$(sql -c 'SELECT sql_error > 5, sql_warning FROM sql_firewall.sql_firewall_stat')" 't|1'
equals 'constants are hidden' \
	"$(sql -c "SELECT query FROM sql_firewall.sql_firewall_statements WHERE query LIKE 'SELECT v FROM public_data WHERE%'")" \
	'SELECT v FROM public_data WHERE id = ?'

rules='SELECT userid, dbid, queryid, relhash, is_utility, query, calls FROM sql_firewall.sql_firewall_statements'
count=$(sql -c "SELECT count(*) FROM ($rules) r")
sql -c "COPY ($rules) TO '/tmp/rules.csv' (FORMAT csv)" >/dev/null
sql -c 'SELECT sql_firewall_reset()' >/dev/null
equals 'reset' "$(sql -c "SELECT count(*) FROM ($rules) r")" 0
sql <<SQL >/dev/null
CREATE TABLE saved (userid oid, dbid oid, queryid bigint, relhash bigint, is_utility boolean, query text, calls bigint);
COPY saved FROM '/tmp/rules.csv' (FORMAT csv);
SELECT sql_firewall_add_rule(userid, dbid, queryid, relhash, is_utility, query, calls) FROM saved;
SELECT sql_firewall_save_rules();
SQL
equals 'export and import' "$(sql -c "SELECT count(*) FROM ($rules) r")" "$count"

mode enforcing
restart
allowed 'rules survive restart' -U app -c 'SELECT v FROM public_data WHERE id = 2'
kill -9 "$(head -n 1 "$PGDATA/postmaster.pid")"
sleep 2
pg_ctl start -s -w -l /tmp/server.log
allowed 'saved rules survive a crash' -U app -c 'SELECT v FROM public_data WHERE id = 3'
mode learning
out=$(sql -c 'SELECT sql_firewall_reset()')
case $out in *'disable mode'*) ok 'change rules only when disabled' ;; *) not_ok 'change rules only when disabled' "$out" ;; esac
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
