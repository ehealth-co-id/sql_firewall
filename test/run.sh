#!/bin/sh
# Integration tests.  Needs an installed sql_firewall and a non-root user.
set -u
PATH="${PGBIN:-$(pg_config --bindir)}:$PATH"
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
# Changes take a moment to reach shared memory.  settle [psql args]: wait until
# it holds what the table holds and nothing waits to be saved.
settle() {
	for _ in $(seq 1 100); do
		[ "$(PGOPTIONS='-c sql_firewall.firewall=disabled' psql -X -q -At -d postgres "$@" -c "
			WITH m AS (SELECT dbname, rolename, digest, status FROM sql_firewall.sql_firewall_statements),
			     r AS (SELECT dbname, rolename, digest, status FROM sql_firewall.statements
			           WHERE fingerprint_version = 2),
			     t AS (SELECT dbname, rolename, digest FROM r WHERE status = 'approved'),
			     a AS (SELECT dbname, rolename, digest FROM m WHERE status = 'approved')
			SELECT NOT EXISTS (SELECT FROM m WHERE status = 'learned')
			   AND NOT EXISTS ((TABLE a EXCEPT TABLE t) UNION ALL (TABLE t EXCEPT TABLE a))
			   AND (pg_is_in_recovery() OR NOT EXISTS (
			        (SELECT dbname, rolename, digest FROM m WHERE status = 'observed'
			         EXCEPT SELECT dbname, rolename, digest FROM r)
			        UNION ALL
			        (SELECT dbname, rolename, digest FROM m WHERE status = 'pending'
			         EXCEPT SELECT dbname, rolename, digest FROM r WHERE status = 'pending')))" 2>/dev/null)" = t ] && return
		sleep 0.1
	done
	echo '     (rules did not settle)'
}
mode() {
	settle
	echo "sql_firewall.firewall = '$1'" > "$PGDATA/mode.conf"
	loaded=$(load_time)
	pg_ctl reload -s
	# until new sessions see the new configuration
	for _ in $(seq 1 100); do
		[ "$(load_time)" != "$loaded" ] && return
		sleep 0.05
	done
	echo '     (configuration was not reloaded)'
}
load_time() { PGOPTIONS='-c sql_firewall.firewall=disabled' psql -X -q -At -d postgres -c 'SELECT pg_conf_load_time()' 2>&1; }
restart() { pg_ctl restart -s -w -l /tmp/server.log -m fast; }

initdb -A trust -E UTF8 >/dev/null
cat >> "$PGDATA/postgresql.conf" <<CONF
logging_collector = off		# on in PGDG's RPMs; the log is read from stderr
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
equals 'permissive: a clean miss is quiet' "$(echo "$out" | grep -c 'WARNING') $(echo "$out" | grep -cx '1|s')" '0 1'
out=$(sql -U app -c 'SELECT * FROM other.public_data')
equals 'permissive: one warning for an unknown table' "$(echo "$out" | grep -c 'WARNING')" 1

mode disabled
equals 'sequence never advanced' "$(sql -c 'SELECT is_called FROM args')" f
equals 'error counter counts' "$(sql -c 'SELECT sql_error > 5, sql_warning FROM sql_firewall.sql_firewall_stat')" 't|1'
equals 'kind is text' "$(sql -c "SELECT string_agg(DISTINCT kind, ',' ORDER BY kind) FROM sql_firewall.sql_firewall_statements")" 'query,utility'
PGOPTIONS='-c sql_firewall.log_decisions=on -c sql_firewall.firewall=permissive' sql -c 'SELECT v FROM public_data WHERE id = 5' >/dev/null
if grep -Eq 'sql_firewall decision: (allowed|no rule), query, digest [0-9a-f]{64}[^:]*: SELECT v FROM public_data WHERE id = \?' /tmp/server.log
then ok 'decisions are logged on request'; else not_ok 'decisions are logged on request' 'no line'; fi
equals 'constants are hidden' \
	"$(sql -c "SELECT query FROM sql_firewall.sql_firewall_statements WHERE status = 'approved' AND query LIKE 'SELECT v FROM public_data WHERE%'")" \
	'SELECT v FROM public_data WHERE id = ?'

# The text kept is on one line, but not where a comment needs the line break.
printf 'SELECT v,\n\t   v ,v\nFROM   public_data\n WHERE id = 5\n   AND v = %s\n' "'a
b'" >/tmp/multiline.sql
printf 'SELECT id, id, v -- why\n  FROM public_data\n' >/tmp/commented.sql
PGOPTIONS='-c sql_firewall.firewall=learning' sql -c "$(cat /tmp/multiline.sql)" -c "$(cat /tmp/commented.sql)" >/dev/null
settle
equals 'text: on one line' "$(sql -c "SELECT query FROM sql_firewall.sql_firewall_statements WHERE query LIKE 'SELECT v, v ,v%'")" \
	'SELECT v, v ,v FROM public_data WHERE id = ? AND v = ?'
equals 'text: a comment keeps its line' "$(sql -c "SELECT position(E'-- why\n' in query) > 0 FROM sql_firewall.sql_firewall_statements WHERE query LIKE 'SELECT id, id, v%'")" t

# Storage and administration.
# rule STATUS QUERY: the number of rules of app with that status and text
rule() { settle; sql -c "SELECT count(*) FROM sql_firewall.sql_firewall_statements WHERE rolename = 'app' AND status = '$1' AND query = '$2'"; }
# change approve|delete QUERY
change() { sql -c "SELECT sql_firewall_$1(dbname, rolename, digest) FROM sql_firewall.sql_firewall_statements WHERE rolename = 'app' AND query = '$2'"; settle; }
approved() { sql -c "SELECT count(*) FROM sql_firewall.sql_firewall_statements WHERE status = 'approved'"; }
kill_cluster() {	# data directory: every server process at once
	pm=$(head -n 1 "$1/postmaster.pid")
	kill -9 "$pm" $(cat "/proc/$pm/task/$pm/children")
	sleep 2
}
start() { pg_ctl start -s -w -l /tmp/server.log || { tail -20 /tmp/server.log; exit 1; }; settle; }
restart() { pg_ctl restart -s -w -l /tmp/server.log -m fast; settle; }
# disabled for one command, whatever the server says
off() { PGOPTIONS='-c sql_firewall.firewall=disabled' sql "$@"; }

sql -c 'CREATE TABLE private (id int)' >/dev/null
mode learning
sql -U app -c 'SELECT id FROM private' >/dev/null
equals 'no rule for a statement without privilege' "$(rule approved 'SELECT id FROM private')$(rule pending 'SELECT id FROM private')" 00
sql -U app -c 'VACUUM public_data' >/dev/null
equals 'learned after its transaction ended' "$(rule approved 'VACUUM public_data')" 1
sql -U app -c 'BEGIN READ ONLY' -c 'SELECT v, v FROM public_data' -c 'COMMIT' >/dev/null
sql -U app -c 'BEGIN' -c 'SELECT v, v, v FROM public_data' -c 'ROLLBACK' >/dev/null
equals 'learned in a read-only transaction' "$(rule approved 'SELECT v, v FROM public_data')" 1
equals 'learned in a rolled-back transaction' "$(rule approved 'SELECT v, v, v FROM public_data')" 1

mode enforcing
q='SELECT id FROM public_data ORDER BY v'
blocked 'approve: blocked before' -U app -c "$q"
mode disabled
equals 'approve: a rejection is pending' "$(rule pending "$q")" 1
if grep -q 'To allow it: SELECT sql_firewall_approve.*in database "postgres"' /tmp/server.log; then ok 'approve: the log says how'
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
off -c "ALTER ROLE app SET sql_firewall.firewall = 'disabled'" >/dev/null
allowed 'modes: per role' -U app -c 'SELECT count(*) FROM secrets'
off -c 'ALTER ROLE app RESET sql_firewall.firewall' >/dev/null
out=$(PGOPTIONS='-c sql_firewall.firewall=disabled' sql -U app -c 'SELECT 1')
case $out in *'permission denied'*) ok 'modes: only superusers choose' ;; *) not_ok 'modes: only superusers choose' "$out" ;; esac

mode enforcing
restart
allowed 'rules survive restart' -U app -c "$q"
kill_cluster "$PGDATA"
start
allowed 'rules survive a crash' -U app -c "$q"

mode disabled
sql -c 'BEGIN' -c "SELECT sql_firewall_delete(dbname, rolename, digest) FROM sql_firewall.sql_firewall_statements WHERE rolename = 'app' AND query = '$q'" -c 'ROLLBACK' >/dev/null
sleep 2
equals 'a rolled-back delete changes nothing' "$(rule approved "$q")" 1
equals 'delete' "$(change delete "$q")" t
kill_cluster "$PGDATA"
start
equals 'a deletion survives a crash' "$(rule approved "$q")" 0
mode enforcing
blocked 'a deleted rule is blocked' -U app -c "$q"
mode learning
equals 'the firewall does not learn its own SQL' "$(off -c 'SELECT 1' >/dev/null; sql -c "SELECT sql_firewall_delete('postgres', 'nobody', decode(repeat('00', 32), 'hex'))" >/dev/null; settle; sql -c "SELECT count(*) FROM sql_firewall.sql_firewall_statements WHERE query LIKE '%sql_firewall.statements%'")" 0

# A row made for another version is ignored, and the statement learned again.
sql -U app -c "$q" >/dev/null
mode disabled
rule approved "$q" >/dev/null
sql -c "UPDATE sql_firewall.statements SET fingerprint_version = 1 WHERE convert_from(query, 'UTF8') = '$q'" >/dev/null
mode enforcing
blocked 'another version: ignored' -U app -c "$q"
if grep -q 'ignores 1 rules made for another version' /tmp/server.log; then ok 'another version: reported'
else not_ok 'another version: reported' 'no line'; fi
mode learning
sql -U app -c "$q" >/dev/null
mode enforcing
allowed 'another version: learned again' -U app -c "$q"
# Another major PostgreSQL version's rules count, as digests are alike.
mode disabled
sql -c "UPDATE sql_firewall.statements SET pg_version = 1 WHERE convert_from(query, 'UTF8') = '$q'" >/dev/null
sleep 2
mode enforcing
allowed 'another major version: still a rule' -U app -c "$q"

# Changes are made in the database that holds the rules.
mode disabled
sql -c 'CREATE DATABASE elsewhere' >/dev/null
sql -d elsewhere -c 'CREATE EXTENSION sql_firewall' >/dev/null
out=$(sql -d elsewhere -c 'SELECT sql_firewall_reset()')
case $out in *'must run in database "postgres"'*) ok 'wrong database: changes refused' ;; *) not_ok 'wrong database: changes refused' "$out" ;; esac

# Query text keeps its own encoding.
sql -c "CREATE DATABASE latin ENCODING 'LATIN1' TEMPLATE template0 LOCALE 'C'" >/dev/null
mode learning
printf 'SELECT 1 AS "caf\351";\n' | PGCLIENTENCODING=LATIN1 psql -X -q -At -U app -d latin >/dev/null
mode disabled
equals 'LATIN1: shown in UTF8' "$(sql -c "SELECT count(*) FROM sql_firewall.sql_firewall_statements WHERE dbname = 'latin' AND status = 'approved' AND query = 'SELECT ? AS \"café\"'")" 1
mode enforcing
if printf 'SELECT 1 AS "caf\351";\n' | PGCLIENTENCODING=LATIN1 psql -X -q -At -U app -d latin -v ON_ERROR_STOP=1 >/dev/null 2>&1
then ok 'LATIN1: allowed'; else not_ok 'LATIN1: allowed' 'blocked'; fi

# Bytes that are no UTF8 stop neither the statement nor the views.
mode disabled
sql -c "CREATE DATABASE bytes ENCODING 'SQL_ASCII' TEMPLATE template0 LOCALE 'C'" >/dev/null
printf 'CREATE TABLE "t\351\377" (a int); GRANT ALL ON "t\351\377" TO app;\n' | psql -X -q -d bytes
mode learning
equals 'SQL_ASCII: learning blocks nothing' "$(printf 'SELECT count(*) FROM "t\351\377";\n' | psql -X -q -At -U app -d bytes 2>&1)" 0
mode enforcing
printf 'SELECT a FROM "t\351\377" /* c */;\n' | psql -X -q -At -U app -d bytes >/dev/null 2>&1
mode disabled
equals 'SQL_ASCII: table known' "$(sql -c "SELECT count(*) FROM sql_firewall.objects WHERE dbname = 'bytes' AND name LIKE '%t\\\\xe9\\\\xff%'")" 1
for view in sql_firewall_statements sql_firewall_recent review; do
	equals "SQL_ASCII: shown in $view" "$(sql -c "SELECT count(*) > 0 FROM sql_firewall.$view v WHERE dbname = 'bytes' AND strpos(v::text, 'xe9') > 0")" t
done
mode enforcing

# A writer that holds the table delays learning, and nothing else.
mode learning
(echo 'BEGIN; LOCK sql_firewall.statements IN EXCLUSIVE MODE;'; sleep 14; echo 'COMMIT;') |
	PGOPTIONS='-c sql_firewall.firewall=disabled' psql -X -q >/dev/null &
sleep 1
sql -U app -c 'SELECT id, id FROM public_data' >/dev/null
sleep 11
PGOPTIONS='-c sql_firewall.firewall=enforcing' psql -X -q -At -c 'SELECT 1' >/dev/null 2>&1
allowed 'locked table: approved rules still work' "dbname=postgres user=app" -c "$q"
if grep -q 'rules are not loaded' /tmp/server.log; then not_ok 'locked table: rules stay current' 'went stale'
else ok 'locked table: rules stay current'; fi
wait
equals 'locked table: learned afterwards' "$(rule approved 'SELECT id, id FROM public_data')" 1

# A stuck loader must not keep deleted rules allowed for ever.
mode enforcing
loader=$(off -c "SELECT pid FROM pg_stat_activity WHERE backend_type = 'sql_firewall loader'")
kill -STOP "$loader"
sleep 12
out=$(sql -U app -c "$q")
case $out in *'rules are not loaded'*) ok 'stuck loader: blocks' ;; *) not_ok 'stuck loader: blocks' "$out" ;; esac
kill -CONT "$loader"
sleep 2
allowed 'stuck loader: recovers' -U app -c "$q"

# A reset during learning forgets what was about to be saved.
mode learning
(seq 2001 2200 | sed 's/.*/SET work_mem = &;/' | sql -U app >/dev/null)
sql -c 'SELECT sql_firewall_reset()' >/dev/null
sleep 3
equals 'reset during learning: nothing comes back' "$(sql -c "SELECT count(*) FROM sql_firewall.statements WHERE convert_from(query, 'UTF8') LIKE 'SET work_mem%'")" 0

# Rules are in pg_dump.
sql -U app -c "$q" >/dev/null
mode disabled
if pg_dump postgres | grep -q '^COPY sql_firewall.statements '; then ok 'pg_dump includes the rules'
else not_ok 'pg_dump includes the rules' 'no COPY'; fi

# A standby gets the rules with the table.
standby=/tmp/fwstandby
pg_basebackup --checkpoint=fast -D "$standby" -R
standby_start() { pg_ctl -D "$standby" -o "-p 5433 $1" start -s -w -l /tmp/standby.log || { tail -20 /tmp/standby.log; exit 1; }; }
echo "sql_firewall.firewall = 'enforcing'" > "$standby/mode.conf"
standby_start ''
on_standby() { sql -p 5433 "$@"; }
# until_standby allowed|blocked NAME: wait for app's $q to behave so there
until_standby() {
	for _ in $(seq 1 100); do
		out=$(on_standby -U app -c "$q" 2>&1) && got=allowed || got=blocked
		case $out in *'not loaded'*) got=loading ;; esac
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
standby_start ''
until_standby allowed 'standby: rules after restart'
kill_cluster "$standby"
standby_start ''
until_standby allowed 'standby: rules after a crash'
out=$(PGOPTIONS='-c sql_firewall.firewall=disabled' on_standby -c 'SELECT sql_firewall_reset()')
case $out in *'on a standby'*) ok 'standby: changes refused' ;; *) not_ok 'standby: changes refused' "$out" ;; esac

# With a synchronous standby down, a change waits like any commit.
sql -c "ALTER SYSTEM SET synchronous_standby_names = '*'" -c 'SELECT pg_reload_conf()' >/dev/null
sleep 2
pg_ctl -D "$standby" stop -s -m fast
timeout 3 psql -X -q -c "SELECT sql_firewall_reset()" >/dev/null 2>&1
equals 'synchronous: a change waits' $? 124
sql -c 'ALTER SYSTEM RESET synchronous_standby_names' -c 'SELECT pg_reload_conf()' >/dev/null
standby_start ''
sleep 2
mode learning
sql -U app -c "$q" >/dev/null
mode disabled
until_standby allowed 'standby: learned rules arrive'

pg_ctl -D "$standby" promote -s -w
echo "sql_firewall.firewall = 'learning'" > "$standby/mode.conf"
pg_ctl -D "$standby" reload -s
sleep 1
q3='SELECT v, id FROM public_data'
on_standby -U app -c "$q3" >/dev/null
settle -p 5433
equals 'promoted standby: learns' "$(PGOPTIONS='-c sql_firewall.firewall=disabled' on_standby -c "SELECT count(*) FROM sql_firewall.statements WHERE convert_from(query, 'UTF8') = '$q3'")" 1
pg_ctl -D "$standby" stop -s -m fast

# A standby without the library keeps replicating.
rm -rf "$standby"
pg_basebackup --checkpoint=fast -D "$standby" -R
standby_start '-c shared_preload_libraries='
mode disabled
sql -c 'CREATE TABLE after_library ()' >/dev/null
for _ in $(seq 1 50); do [ "$(on_standby -c "SELECT to_regclass('after_library')")" = after_library ] && break; sleep 0.2; done
equals 'standby without the library keeps replicating' "$(on_standby -c "SELECT to_regclass('after_library')")" after_library
pg_ctl -D "$standby" stop -s -m fast

mode disabled
sql -c 'SELECT sql_firewall_reset()' >/dev/null
settle
equals 'reset' "$(sql -c 'SELECT count(*) FROM sql_firewall.sql_firewall_statements')" 0

# With sql_firewall.max lowered below the number of rules, the table keeps them.
mode learning
seq 1001 1105 | sed 's/.*/SET work_mem = &;/' | sql -U app >/dev/null
mode disabled
before=$(approved)
echo 'sql_firewall.max = 100' >>"$PGDATA/mode.conf"
pg_ctl restart -s -w -l /tmp/server.log -m fast
sleep 2
equals 'lowered max: as many as fit are loaded' "$(approved)" 100
if grep -q 'could not load 5 rules' /tmp/server.log; then ok 'lowered max: reported'; else not_ok 'lowered max: reported' 'no line'; fi
# Refused statements have room of their own, so that full rules don't lose them.
refuse="UPDATE sql_firewall.statements SET status = 'refused' WHERE digest =
	(SELECT digest FROM sql_firewall.statements WHERE status = 'approved' AND
	 digest NOT IN (SELECT digest FROM sql_firewall.sql_firewall_statements) LIMIT 1)"
off -c "$refuse" >/dev/null
sleep 2
equals 'lowered max: a refusal is still loaded' "$(off -c "SELECT count(*) FROM sql_firewall.sql_firewall_statements WHERE status = 'refused'")" 1
off -c "UPDATE sql_firewall.statements SET status = 'approved' WHERE status = 'refused'" >/dev/null
sleep 2
mode learning
printf 'SET work_mem = %s;\n' 2001 2002 2003 | sql -U app >/dev/null
equals 'full: warned once, not per statement' "$(grep -c 'WARNING:.*cannot learn more than' /tmp/server.log)" 1
sql -c "SELECT sql_firewall_delete(dbname, rolename, digest) FROM sql_firewall.sql_firewall_statements LIMIT 1" >/dev/null
echo "sql_firewall.firewall = 'disabled'" > "$PGDATA/mode.conf"
restart
equals 'lowered max: only the deleted rule is gone' "$(approved)" "$((before - 1))"
sql -c 'SELECT sql_firewall_reset()' >/dev/null

# A rule set: databases and roles that share their rules.  The second tenant's
# table has the same columns in another order, and one more.
mode disabled
sql -c 'CREATE DATABASE t1' -c 'CREATE DATABASE t2' \
	-c 'CREATE ROLE ten1 LOGIN' -c 'CREATE ROLE ten2 LOGIN' -c 'CREATE ROLE loner LOGIN' \
	-c "ALTER ROLE ten1 SET sql_firewall.rule_set = 'family'" \
	-c "ALTER ROLE ten2 SET sql_firewall.rule_set = 'family'" >/dev/null
sql -d t1 -c 'CREATE TABLE p (id int, name text, active bool)' \
	-c 'GRANT ALL ON p TO ten1, ten2, loner' >/dev/null
sql -d t2 -c 'CREATE TABLE p (active bool, extra int, name text, id int)' \
	-c 'GRANT ALL ON p TO ten1, ten2, loner' >/dev/null
family() {
	cat <<'SQL'
SELECT id, name FROM p WHERE active
INSERT INTO p (id, name, active) VALUES (1, 'x', true)
INSERT INTO p (id, name, active) VALUES (1, 'x', true), (2, 'y', true)
INSERT INTO p (name, id) SELECT name, id FROM p
UPDATE p SET name = 'y', active = false WHERE id = 1
UPDATE p SET (name, active) = (SELECT 'z'::text, false) WHERE id = 1
INSERT INTO p (id, name) VALUES (1, 'x') ON CONFLICT DO NOTHING
DELETE FROM p WHERE id = 1
SQL
}
mode learning
family | while read -r q; do sql -d t1 -U ten1 -c "$q" >/dev/null; done
equals 'rule set: stored under its name and no role' "$(settle; sql -c "SELECT count(DISTINCT (dbname, rolename)) || ' ' || min(dbname) || '/' || min(rolename) FROM sql_firewall.statements WHERE dbname IN ('family', 't1')")" '1 family/'
mode enforcing
family >"$PGDATA/family"
while read -r q; do allowed "rule set, other tenant: $q" -d t2 -U ten2 -c "$q"; done <"$PGDATA/family"
blocked 'rule set: written columns still matter' -d t2 -U ten2 -c 'UPDATE p SET id = 2 WHERE id = 1'
blocked 'rule set: a role outside it' -d t2 -U loner -c 'DELETE FROM p WHERE id = 1'
mode disabled
out=$(sql -d t2 -U ten2 -c "SET sql_firewall.rule_set = 'other'")
case $out in *'permission denied'*) ok 'rule set: a tenant cannot choose it' ;; *) not_ok 'rule set: a tenant cannot choose it' "$out" ;; esac
equals 'rule set: rejection approved for all' "$(sql -c "SELECT bool_and(sql_firewall_approve(dbname, rolename, digest)) FROM sql_firewall.sql_firewall_statements WHERE dbname = 'family' AND status = 'pending'")" t
mode enforcing
allowed 'rule set: approved rule reaches the other tenant' -d t1 -U ten1 -c 'UPDATE p SET id = 2 WHERE id = 1'
mode disabled
out=$(sql -c "ALTER ROLE loner SET sql_firewall.rule_set = '$(printf 'x%.0s' $(seq 1 64))'")
case $out in *'at most 63 bytes'*) ok 'rule set: name length checked' ;; *) not_ok 'rule set: name length checked' "$out" ;; esac
rm -f "$PGDATA/family"

# Identity: what one rule does and does not cover.
mode disabled
sql <<'SQL' >/dev/null || exit 1
SELECT sql_firewall_reset();
CREATE TABLE items (id int, v text);
CREATE TABLE coded (v text, code varchar, big bigint);
GRANT ALL ON coded TO app;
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
pair 'IN list, varchar'    allowed "SELECT v FROM coded WHERE code IN ('a','b')"  "SELECT v FROM coded WHERE code IN ('c','d','e')"
pair 'NOT IN, varchar'     allowed "SELECT v FROM coded WHERE code NOT IN ('a','b')" "SELECT v FROM coded WHERE code NOT IN ('c','d','e')"
pair 'IN list, bigint'     allowed 'SELECT v FROM coded WHERE big IN (1,2)'       'SELECT v FROM coded WHERE big IN (3,4,5)'
pair 'IN list, other column' blocked "SELECT big FROM coded WHERE v IN ('a','b')" "SELECT big FROM coded WHERE code IN ('a','b')"
pair 'IN list, converted to names' blocked "SELECT v FROM coded WHERE v = ANY (ARRAY['a','b']::regclass[]::text[])" "SELECT v FROM coded WHERE v = ANY (ARRAY['items','secrets','public_data']::regclass[]::text[])"
pair 'VALUES rows'         allowed "INSERT INTO items VALUES (1,'a'),(2,'b')"    "INSERT INTO items VALUES (3,'c'),(4,'d'),(5,'e')"
pair 'VALUES row order'    allowed "INSERT INTO items VALUES (1,'a'),(2,NULL)"   "INSERT INTO items VALUES (3,NULL),(4,'b')"
pair 'other cursor name'   allowed 'BEGIN; DECLARE c2 CURSOR FOR SELECT v FROM items WHERE id = 1; FETCH 2 FROM c2; CLOSE c2; COMMIT' 'BEGIN; DECLARE c3 CURSOR FOR SELECT v FROM items WHERE id = 1; FETCH 2 FROM c3; CLOSE c3; COMMIT'
pair 'FETCH count'         blocked 'BEGIN; DECLARE c4 CURSOR FOR SELECT v FROM items WHERE id = 1; FETCH 3 FROM c4; COMMIT' 'BEGIN; DECLARE c4 CURSOR FOR SELECT v FROM items WHERE id = 1; FETCH 4 FROM c4; COMMIT'
pair 'CLOSE ALL'           blocked 'BEGIN; DECLARE c5 CURSOR FOR SELECT v FROM items WHERE id = 1; CLOSE c5; COMMIT' 'BEGIN; DECLARE c5 CURSOR FOR SELECT v FROM items WHERE id = 1; CLOSE ALL; COMMIT'
pair 'grouped, from a subquery' allowed 'SELECT v, (SELECT count(*) FROM other.items o WHERE o.v = t.v) FROM items t GROUP BY t.v' 'SELECT x.v, (SELECT count(*) FROM other.items y WHERE y.v = x.v) FROM items x GROUP BY x.v'
pair 'grouping column'     blocked 'SELECT count(*) FROM items GROUP BY v'        'SELECT count(*) FROM items GROUP BY id'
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

# Without the table nothing is known to be allowed.
sql -c 'DROP EXTENSION sql_firewall' >/dev/null
echo "sql_firewall.firewall = 'enforcing'" > "$PGDATA/mode.conf"
pg_ctl reload -s
sleep 12
out=$(sql -U app -c 'SELECT 1')
case $out in *'rules are not loaded'*) ok 'extension dropped: blocks' ;; *) not_ok 'extension dropped: blocks' "$out" ;; esac
echo "sql_firewall.firewall = 'disabled'" > "$PGDATA/mode.conf"
pg_ctl reload -s
sleep 1
sql -c 'CREATE EXTENSION sql_firewall' >/dev/null
# shared memory still holds what was seen for the dropped table
sql -c 'SELECT sql_firewall_reset()' >/dev/null

# Risk flags are logged; they don't decide anything.
mode disabled
sql <<'SQL' >/dev/null || exit 1
SELECT sql_firewall_reset();
CREATE TABLE risky (id int, v text);
CREATE TABLE guarded (id int, owner name);
ALTER TABLE guarded ENABLE ROW LEVEL SECURITY;
CREATE POLICY p ON guarded USING (owner = current_user OR 1 = 0);
CREATE VIEW both_tables AS SELECT v FROM risky UNION SELECT v FROM public_data;
CREATE VIEW always AS SELECT v FROM risky WHERE id = 1 OR 1 = 1;
CREATE VIEW over_views AS SELECT v FROM both_tables;
GRANT ALL ON risky, guarded, both_tables, always, over_views TO app;
SQL
# flagged FLAGS STATEMENT [ROLE]
flagged() {
	lines=$(wc -l </tmp/server.log)
	out=$(PGOPTIONS='-c sql_firewall.firewall=learning -c sql_firewall.log_decisions=on' sql -c "$2") ||
		not_ok "risk, run: $2" "$out"
	equals "risk: $2" "$(tail -n +$((lines + 1)) /tmp/server.log | sed -n 's/.*DETAIL:  Risks: //p' | sort -u)" "$1"
}
flagged no_where 'DELETE FROM risky'
flagged no_where 'UPDATE risky SET v = v WHERE true'
flagged no_where 'DELETE FROM risky USING public_data p WHERE p.id = 1'
flagged no_where 'WITH d AS (DELETE FROM risky RETURNING id) SELECT * FROM d'
flagged '' 'DELETE FROM risky WHERE id = 1'
flagged '' 'DELETE FROM risky WHERE EXISTS (SELECT 1 FROM public_data p WHERE p.id = risky.id)'
flagged constant_or 'SELECT v FROM risky WHERE id = 1 OR 1 = 1'
flagged constant_or 'SELECT v FROM risky WHERE id = id'
flagged '' 'SELECT v FROM risky WHERE id = 1 OR v = current_user'
flagged union 'SELECT v FROM risky UNION SELECT v FROM public_data'
flagged union 'SELECT * FROM (SELECT v FROM risky UNION SELECT v FROM public_data) s'
flagged '' 'WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 3) SELECT n FROM r'
flagged '' 'SELECT v FROM both_tables'
flagged '' 'SELECT v FROM always'
flagged '' 'SELECT v FROM over_views'
flagged union 'SELECT v FROM always UNION SELECT v FROM over_views'
flagged '' 'SELECT id FROM guarded'
flagged '' "SELECT current_setting('work_mem')"
flagged listed_function 'SELECT pg_sleep(0)'
flagged listed_function 'SELECT v FROM risky WHERE id = 1 AND pg_sleep(0) IS NULL'
flagged listed_function "SELECT * FROM ts_stat('SELECT ''a''::tsvector')"
flagged constant_and 'SELECT v FROM risky WHERE id = 1 AND 1 = 1'
flagged constant_and 'SELECT v FROM risky WHERE id = 1 AND 1 = 0'
flagged constant_and "SELECT v FROM risky WHERE id = 1 AND substr('ab', 1, 1) = 'a'"
flagged constant_or 'SELECT v FROM risky WHERE id = 1 OR 1 = 0'
flagged '' 'SELECT v FROM risky WHERE id = 1 OR false'
flagged '' 'SELECT v FROM risky WHERE id = 1 AND true'
flagged '' 'SELECT v FROM risky WHERE 1 = 1'
flagged '' 'SELECT v FROM risky WHERE id = 1 AND v = current_user'
flagged no_where 'EXPLAIN DELETE FROM risky'
# What a statement uses is logged with it.
sql <<'SQL' >/dev/null || exit 1
CREATE TABLE parent (id int PRIMARY KEY, note text);
CREATE TABLE child (p int REFERENCES parent ON DELETE CASCADE);
CREATE TABLE parts (id int) PARTITION BY RANGE (id);
CREATE TABLE part1 PARTITION OF parts FOR VALUES FROM (0) TO (10);
CREATE FUNCTION twice(int) RETURNS int IMMUTABLE LANGUAGE sql AS 'SELECT $1 * 2';
CREATE VIEW notes AS SELECT note FROM parent;
INSERT INTO parent VALUES (1, 'x');
INSERT INTO child VALUES (1);
SQL
# uses USES STATEMENT: the last statement logged is the one given, not one it ran
uses() {
	lines=$(wc -l </tmp/server.log)
	out=$(PGOPTIONS='-c sql_firewall.firewall=learning -c sql_firewall.log_decisions=on' sql -c "$2") ||
		not_ok "uses, run: $2" "$out"
	equals "uses: $2" "$(tail -n +$((lines + 1)) /tmp/server.log | sed -n 's/.*Uses: //p' | sort -u | paste -sd ';')" "$1"
}
uses 'select public.risky' 'SELECT v FROM risky'
uses 'insert public.risky' "INSERT INTO risky VALUES (1, 'a')"
uses 'select public.risky, update public.risky' 'UPDATE risky SET v = v WHERE id = 1'
uses 'select public.risky' 'SELECT v FROM risky WHERE id = 1 FOR UPDATE'
uses 'select public.notes' 'SELECT note FROM notes'
uses 'select public.parts' 'SELECT id FROM parts'
uses '' 'SELECT lower(upper(1::text))'
uses 'function public.twice' 'SELECT twice(2)'
uses 'function pg_catalog.pg_sleep' 'SELECT pg_sleep(0)'
uses 'function pg_catalog.now' 'SELECT now()'
uses '' 'CREATE TEMP TABLE scratch (id int); SELECT id FROM scratch'
# Learning keeps them as known objects.
settle
equals 'objects: learned' "$(sql -c "SELECT string_agg(action || ' ' || name, ', ' ORDER BY name, action) FROM sql_firewall.objects WHERE name IN ('public.risky', 'public.twice', 'public.notes')")" \
	'select public.notes, delete public.risky, insert public.risky, select public.risky, update public.risky, function public.twice'
equals 'objects: none for a temporary table' "$(sql -c "SELECT count(*) FROM sql_firewall.objects WHERE name LIKE '%scratch%'")" 0
# A generic plan carries the flags of the statement it was made from.
lines=$(wc -l </tmp/server.log)
PGOPTIONS='-c sql_firewall.firewall=learning -c sql_firewall.log_decisions=on -c plan_cache_mode=force_generic_plan' \
	sql -c 'PREPARE g(int) AS SELECT id FROM risky WHERE id = $1 OR 1 = 1' -c 'EXECUTE g(1)' -c 'EXECUTE g(2)' >/dev/null
equals 'risk: cached plan' "$(tail -n +$((lines + 1)) /tmp/server.log | grep -c 'DETAIL:  Risks: constant_or' | grep -c '^[2-9]')" 1
mode enforcing
lines=$(wc -l </tmp/server.log)
blocked 'risk: rejected' -c 'UPDATE risky SET id = 0'
equals 'risk: rejection logs it' "$(tail -n +$((lines + 1)) /tmp/server.log | grep -c 'Risks: no_where')" 1
mode disabled

equals 'objects: forgotten by a reset' "$(sql -c 'SELECT sql_firewall_reset()' -c 'SELECT count(*) FROM sql_firewall.objects' | tail -1)" 0

# Statements without a rule are kept in the table, as evidence for a person.
mode disabled
sql -c 'CREATE TABLE seen (id int, v text)' -c 'GRANT ALL ON seen TO app' >/dev/null
# row COLUMNS QUERY
row() { settle; off -c "SELECT $1 FROM sql_firewall.statements WHERE convert_from(query, 'UTF8') = '$2'"; }
s1='SELECT v FROM seen'
mode permissive
sql -U app -c "$s1" >/dev/null
equals 'seen: observed' "$(row "concat_ws(' ', status, rolename, roles::text, days, uses::text)" "$s1")" \
	'observed app {app} 1 {"select public.seen"}'
mode disabled
sql -c 'UPDATE sql_firewall.statements SET last_seen = last_seen - 1' >/dev/null
restart
mode permissive
sql -U app -c "$s1" >/dev/null
sleep 2
equals 'seen: another day counts' "$(row days "$s1")" 2
mode enforcing
blocked 'seen: observed is not allowed' -U app -c "$s1"
equals 'seen: a rejection is pending' "$(row status "$s1")" pending
mode disabled
restart
equals 'seen: approved after a restart' "$(sql -c "SELECT sql_firewall_approve(dbname, rolename, digest) FROM sql_firewall.statements WHERE status = 'pending'")" t
equals 'seen: approval records who' "$(row "concat_ws(' ', status, decided_by)" "$s1")" 'approved postgres'
equals 'seen: approval adds objects' "$(sql -c 'SELECT action, name FROM sql_firewall.objects')" 'select|public.seen'
mode enforcing
allowed 'seen: allowed once approved' -U app -c "$s1"
s2='SELECT id FROM seen'
mode permissive
sql -U app -c "$s2" >/dev/null
mode learning
sql -U app -c "$s2" >/dev/null
equals 'seen: observed, then learned' "$(row status "$s2")" approved
mode disabled
sql -c "UPDATE sql_firewall.statements SET status = 'refused' WHERE convert_from(query, 'UTF8') = '$s2'" >/dev/null
sleep 2
mode enforcing
blocked 'refused: blocked' -U app -c "$s2"
mode learning
sql -U app -c "$s2" >/dev/null
sleep 2
equals 'refused: not learned again' "$(row status "$s2")" refused
mode disabled
equals 'refused: a person can approve it' "$(change approve "$s2")" t
sql -c 'CREATE TABLE vetoed (id int)' -c 'GRANT ALL ON vetoed TO app' >/dev/null
s3='SELECT id FROM vetoed'
mode permissive
sql -U app -c "$s3" >/dev/null
settle
off -c "UPDATE sql_firewall.statements SET status = 'refused' WHERE convert_from(query, 'UTF8') = '$s3'" >/dev/null
sleep 2
mode learning
sql -U app -c "$s3" >/dev/null
sleep 2
equals 'refused: its objects are not learned' "$(off -c "SELECT count(*) FROM sql_firewall.objects WHERE name = 'public.vetoed'")" 0
sql -U app -c 'DELETE FROM seen' >/dev/null
equals 'learned: its checks are kept' "$(row checks 'DELETE FROM seen')" '{no_where}'
# In permissive, a statement without a rule passes quietly unless a check fires.
mode disabled
sql -c 'CREATE TABLE calm (id int, v text)' -c 'CREATE TABLE strange (id int)' \
	-c "CREATE FUNCTION odd() RETURNS int LANGUAGE sql STABLE AS 'SELECT 1'" \
	-c "CREATE FUNCTION commented() RETURNS bigint LANGUAGE plpgsql STABLE AS \$\$BEGIN
		RETURN (SELECT count(*) FROM calm /* all of them */); END\$\$" \
	-c 'GRANT ALL ON calm, strange TO app' >/dev/null
mode learning
sql -U app -c 'SELECT v FROM calm' -c 'SELECT commented()' >/dev/null
settle
off -c 'SELECT sql_firewall_stat_reset()' >/dev/null
mode permissive
# reports NAME WARNINGS STATEMENT [CHECKS]
reports() {
	out=$(sql -U app -c "$3")
	equals "$1" "$(echo "$out" | grep -c 'Prohibited')" "$2"
	[ $# -lt 4 ] || equals "$1: recorded" "$(row checks "$(echo "$3" | sed "s/'/''/g")")" "$4"
}
reports 'permissive: a new statement on known objects' 0 'SELECT id FROM calm' '{}'
reports 'permissive: unknown table' 1 'SELECT id FROM strange' '{unknown_table}'
reports 'permissive: reported once' 0 'SELECT id FROM strange'
reports 'permissive: unknown action' 1 'DELETE FROM calm WHERE v IS NULL' '{unknown_table}'
reports 'permissive: unknown function' 1 'SELECT odd()' '{unknown_function}'
reports 'permissive: unknown utility' 1 'SHOW lock_timeout' '{unknown_utility}'
reports 'permissive: transaction control' 0 'START TRANSACTION READ ONLY'
reports 'permissive: comment' 1 'SELECT v, v FROM calm /* x */' '{comment}'
reports 'permissive: comment after the statement' 1 'SELECT id, v FROM calm; -- x'
reports 'permissive: dashes in a string' 0 "SELECT v, '-- /*' FROM calm"
reports 'permissive: comment inside a function' 0 'SELECT commented(), 1'
equals 'permissive: counted per check' \
	"$(off -c "SELECT count FROM sql_firewall.sql_firewall_checks WHERE rolename = 'app' AND \"check\" = 'unknown_table'")" 3
equals 'permissive: every miss counted' \
	"$(off -c "SELECT count > 10 FROM sql_firewall.sql_firewall_checks WHERE rolename = 'app' AND \"check\" = 'no_rule'")" t
# DDL would reach every database and role of a rule set.
ddl='CREATE TEMP TABLE d (id int)'
mode learning
sql -d t1 -U ten1 -c "$ddl" >/dev/null
equals 'ddl: a rule set waits for a person' "$(row "concat_ws(' ', status, dbname, roles::text)" "$ddl")" 'pending family {ten1}'
ddl2='CREATE TEMP TABLE d2 (id int)'
sql -U app -c "$ddl2" >/dev/null
equals 'ddl: a role of its own learns it' "$(row status "$ddl2")" approved
# The columns of each table action are recorded.
mode disabled
sql -c 'CREATE TABLE wide (a int, b int, c int, d int)' -c 'GRANT ALL ON wide TO app' >/dev/null
# columns ACTION
columns() { settle; sleep 2; off -c "SELECT array(SELECT unnest(columns) ORDER BY 1) FROM sql_firewall.objects
	WHERE name = 'public.wide' AND action = '$1'"; }
mode learning
sql -U app -c 'SELECT a FROM wide WHERE b = 1' -c 'INSERT INTO wide (a, c) VALUES (1, 2)' \
	-c 'UPDATE wide SET d = 1 WHERE a = 1' >/dev/null
equals 'columns: read' "$(columns select)" '{a,b}'
equals 'columns: inserted' "$(columns insert)" '{a,c}'
equals 'columns: updated' "$(columns update)" '{d}'
# A session that has learned a statement learns it again once it is forgotten.
(echo 'SELECT a FROM wide WHERE b = 1;'; sleep 3; echo 'SELECT a FROM wide WHERE b = 1;'; sleep 1
	off -c "DELETE FROM sql_firewall.objects WHERE name = 'public.wide' AND action = 'select'" >/dev/null
	sleep 3; echo 'SELECT a FROM wide WHERE b = 1;'; sleep 1) | sql -U app >/dev/null
equals 'columns: learned again by the same session' "$(columns select)" '{a,b}'
# An open session follows a change to sql_firewall.sensitive_functions.
sql -U app -c "SELECT a, lower('x') FROM wide" >/dev/null
mode enforcing
out=$( (echo "SELECT a, lower('y') FROM wide;"; sleep 1
	echo "sql_firewall.sensitive_functions = 'lower'" >>"$PGDATA/mode.conf"; pg_ctl reload -s; sleep 1
	echo "SELECT a, lower('z') FROM wide;") | sql -U app)
case $out in
*'1|y'*'Prohibited SQL statement'*) ok 'sensitive: an open session follows the setting' ;;
*) not_ok 'sensitive: an open session follows the setting' "$out" ;;
esac
mode permissive
sql -U app -c 'SELECT c FROM wide' -c 'DELETE FROM wide WHERE d = 9' >/dev/null
equals 'columns: observed adds to a known table action' "$(columns select)" '{a,b,c,d}'
equals 'columns: observed adds no table action' \
	"$(off -c "SELECT count(*) FROM sql_firewall.objects WHERE name = 'public.wide' AND action = 'delete'")" 0
sql -U app -c 'SELECT wide FROM wide' >/dev/null
equals 'columns: a whole row' "$(columns select)" '{*,a,b,c,d}'
# A statement's parts are kept, to form templates from.
mode permissive
sql -U app -c "SELECT v, id, v FROM calm WHERE v = 'a'" -c "SELECT v, id, v FROM calm WHERE id > 1 AND v = 'b'" \
	-c 'SELECT v, id, v FROM calm' -c 'DELETE FROM calm WHERE v IS NOT NULL' -c 'DELETE FROM calm' >/dev/null
settle
parts="FROM sql_firewall.statements a, sql_firewall.statements b
	WHERE convert_from(a.query, 'UTF8') = 'SELECT v, id, v FROM calm WHERE v = ?'
	AND convert_from(b.query, 'UTF8') = 'SELECT v, id, v FROM calm WHERE id > ? AND v = ?'"
equals 'split: the same base' "$(off -c "SELECT a.base = b.base AND a.digest <> b.digest $parts")" t
equals 'split: shared filter' "$(off -c "SELECT cardinality(a.filters), cardinality(b.filters), a.filters <@ b.filters $parts")" '1|2|t'
equals 'split: no WHERE, the same base' "$(off -c "SELECT c.base = a.base, cardinality(c.filters) FROM sql_firewall.statements a, sql_firewall.statements c
	WHERE convert_from(a.query, 'UTF8') = 'SELECT v, id, v FROM calm WHERE v = ?'
	AND convert_from(c.query, 'UTF8') = 'SELECT v, id, v FROM calm'")" 't|0'
equals 'split: a base is no whole statement' "$(off -c "SELECT count(*) FROM sql_firewall.statements WHERE base IN (SELECT digest FROM sql_firewall.statements)")" 0
# What keeps a statement from being listed for approval is noted with it.
mode permissive
sql -U app -c 'SELECT v FROM calm FOR UPDATE' -c 'SELECT random() FROM calm' \
	-c 'WITH d AS (DELETE FROM calm WHERE v IS NULL RETURNING id) SELECT id FROM d' >/dev/null
equals 'traits: locking' "$(row traits 'SELECT v FROM calm FOR UPDATE')" '{locks}'
equals 'traits: volatile function' "$(row traits 'SELECT random() FROM calm')" '{volatile_function}'
equals 'traits: writing CTE' "$(row traits 'WITH d AS (DELETE FROM calm WHERE v IS NULL RETURNING id) SELECT id FROM d')" '{writing_cte}'
equals 'traits: none' "$(row traits 'SELECT id FROM calm')" '{}'
# What a statement uses may be too long to keep whole.
mode disabled
long=a_table_with_a_name_long_enough_to_fill_the_room
for i in $(seq 1 20); do
	sql -c "CREATE TABLE ${long}_$i (id int)" -c "GRANT ALL ON ${long}_$i TO app"
done >/dev/null
many="SELECT FROM $(seq 1 20 | sed "s/.*/${long}_&/" | paste -sd ,)"
mode permissive
sql -U app -c "$many" >/dev/null
settle
# its text is cut short too, so it can't be looked up by it
equals 'uses: marked when cut short' "$(off -c 'SELECT count(*) FROM sql_firewall.statements WHERE NOT uses_complete AND cardinality(uses) BETWEEN 1 AND 19')" 1
equals 'uses: otherwise complete' "$(row uses_complete "$s1")" t
# Known objects that don't fit are reported.
mode disabled
sql -c "INSERT INTO sql_firewall.objects SELECT 'many', 'x', 'select', 'public.t' || i
	FROM generate_series(1, 20100) i" >/dev/null
sleep 3
if grep -q 'could not load [0-9]* known objects' /tmp/server.log; then ok 'objects: overflow reported'
else not_ok 'objects: overflow reported' 'no line'; fi
sql -c "DELETE FROM sql_firewall.objects WHERE dbname = 'many'" >/dev/null
# Evidence is limited, and never takes the room of rules.
mode disabled
sql -c "INSERT INTO sql_firewall.statements (dbname, rolename, kind, digest,
		fingerprint_version, pg_version, encoding, query, status, last_seen)
	SELECT 'flood', 'x', 0, sha256(i::text::bytea), 2,
		current_setting('server_version_num')::int / 10000, 6, 'q', 'pending', current_date - 9
	FROM generate_series(1, 10010) i" >/dev/null
before=$(approved)
# the saver prunes at most once a minute, and at once when it starts
restart
mode permissive
sql -U app -c 'SELECT id, v FROM seen' >/dev/null
sleep 3
equals 'flood: limited' "$(off -c "SELECT count(*) FROM sql_firewall.statements WHERE status IN ('observed', 'pending')")" 10000
mode disabled
equals 'flood: rules kept' "$(approved)" "$before"
mode disabled
sql -c 'SELECT sql_firewall_reset()' >/dev/null

# Guard: a statement without a rule runs unless a chosen check fires.
mode disabled
sql -c 'SELECT sql_firewall_reset()' >/dev/null
sql -c 'CREATE TABLE gt (id int PRIMARY KEY, v text)' -c 'CREATE TABLE unseen (id int)' \
	-c 'CREATE TABLE gchild (p int REFERENCES gt ON DELETE CASCADE)' \
	-c "CREATE FUNCTION gfun() RETURNS int LANGUAGE sql STABLE AS 'SELECT 1'" \
	-c 'INSERT INTO gt VALUES (5, NULL)' -c 'INSERT INTO gchild VALUES (5)' \
	-c 'GRANT ALL ON gt, unseen, gchild TO app' >/dev/null
mode learning
sql -U app -c 'SELECT v FROM gt WHERE id = 1' -c 'DELETE FROM gt WHERE id = 1' -c 'SHOW server_version' >/dev/null
mode guard
allowed 'guard: a learned statement' -U app -c 'SELECT v FROM gt WHERE id = 2'
allowed 'guard: a new statement on known tables' -U app -c 'SELECT id FROM gt'
allowed 'guard: a flag that does not block by default' -U app -c 'SELECT id FROM gt WHERE id = 1 OR 1 = 1'
blocked 'guard: unknown table' -U app -c 'SELECT id FROM unseen'
blocked 'guard: unknown table, again' -U app -c 'SELECT id FROM unseen'
blocked 'guard: unknown action' -U app -c 'UPDATE gt SET v = v WHERE id = 1'
blocked 'guard: unknown function' -U app -c 'SELECT gfun()'
blocked 'guard: unknown utility' -U app -c 'SHOW lock_timeout'
blocked 'guard: unknown table behind EXPLAIN' -U app -c 'EXPLAIN SELECT id FROM unseen'
allowed 'guard: transaction control' -U app -c 'START TRANSACTION READ ONLY'
allowed 'guard: a foreign key cascades' -U app -c 'DELETE FROM gt WHERE id = 5 AND v IS NULL'
equals 'guard: the cascade happened' "$(off -c 'SELECT count(*) FROM gchild')" 0
equals 'guard: traffic adds no table' "$(off -c "SELECT count(*) FROM sql_firewall.objects WHERE name IN ('public.unseen', 'public.gfun')")" 0
equals 'guard: what ran is observed, what did not is pending' \
	"$(row status 'SELECT id FROM gt') $(row status 'SELECT id FROM unseen')" 'observed pending'
# A table action with no new column for a while is sealed.
mode disabled
sql -c 'CREATE TABLE sealme (a int, b int)' -c 'GRANT ALL ON sealme TO app' >/dev/null
mode learning
sql -U app -c 'SELECT a FROM sealme' >/dev/null
settle
sql -c 'ALTER SYSTEM SET sql_firewall.seal_after_days = 0' -c 'SELECT pg_reload_conf()' >/dev/null
sleep 3
mode permissive
sql -U app -c 'SELECT b FROM sealme' >/dev/null
equals 'sealed: a new column is reported' "$(row checks 'SELECT b FROM sealme')" '{unknown_column}'
equals 'sealed: and not learned from traffic' \
	"$(off -c "SELECT columns FROM sql_firewall.objects WHERE name = 'public.sealme'")" '{a}'
mode guard
allowed 'sealed: does not block by default' -U app -c 'SELECT a, b FROM sealme'
mode disabled
sql -c "ALTER ROLE app SET sql_firewall.guard_checks = 'unknown_column'" >/dev/null
mode guard
allowed 'sealed: known columns run' -U app -c 'SELECT a, a FROM sealme'
blocked 'sealed: blocks when chosen' -U app -c 'SELECT b, b FROM sealme'
mode disabled
sql -c 'ALTER ROLE app RESET sql_firewall.guard_checks' -c 'ALTER SYSTEM RESET sql_firewall.seal_after_days' -c 'SELECT pg_reload_conf()' >/dev/null
equals 'review: what guard would block' \
	"$(off -c "SELECT count(*) > 0 FROM sql_firewall.review WHERE status = 'observed' AND checks <> '{}'")" t
mode permissive
sql -U app -c 'EXPLAIN SELECT id, id, id FROM unseen' >/dev/null
equals 'explain: permissive reports what guard would block' \
	"$(off -c "SELECT count(*) FROM sql_firewall.sql_firewall_recent WHERE reason = 'no matching rule, guard would block' AND query = 'EXPLAIN SELECT id, id, id FROM unseen' AND NOT blocked AND checks = 'unknown_table'")" 1
mode disabled
equals 'recent: the block, its reason and check' \
	"$(sql -c "SELECT DISTINCT blocked, reason, checks, rolename FROM sql_firewall.sql_firewall_recent WHERE query = 'SELECT gfun()'")" \
	't|blocked by guard|unknown_function|app'
equals 'status: rules loaded and counted' \
	"$(sql -c 'SELECT rules_loaded, emergency_off, approved >= 3, known_objects >= 2 FROM sql_firewall.sql_firewall_status')" 't|f|t|t'
equals 'status: guard without a blocking check says so' \
	"$(PGOPTIONS='-c sql_firewall.firewall=guard -c sql_firewall.guard_checks=' sql -c 'SELECT blocking_checks IS NULL, warning LIKE $$guard has no%$$ FROM sql_firewall.sql_firewall_status')" 't|t'
equals 'review: pending statements, grouped, with what is new' \
	"$(sql -c "SELECT statements, new_objects FROM sql_firewall.review WHERE rolename = 'app' AND status = 'pending' AND uses = '{\"select public.unseen\"}'")" \
	'1|{"select public.unseen"}'
equals 'review: one decision for a group' \
	"$(sql -c "SELECT sql_firewall_approve_all(dbname, rolename, digests) FROM sql_firewall.review WHERE rolename = 'app' AND uses = '{\"select public.unseen\"}'")" 1
equals 'candidates: none yet' "$(sql -c 'SELECT count(*) FROM sql_firewall.candidates')" 0
sql -c "UPDATE sql_firewall.statements SET days = 3 WHERE status = 'observed'" >/dev/null
equals 'candidates: seen on three days, nothing fired' \
	"$(sql -c "SELECT query FROM sql_firewall.candidates WHERE rolename = 'app' AND query LIKE '%FROM gt%' ORDER BY 1")" 'SELECT id FROM gt'
sql -c "ALTER ROLE app SET sql_firewall.guard_checks = 'no_where'" >/dev/null
mode guard
allowed 'guard_checks: unknown table no longer blocks' -U app -c 'SELECT id, id FROM unseen'
blocked 'guard_checks: the chosen check blocks' -U app -c 'DELETE FROM gt'
mode disabled
out=$(sql -c "ALTER ROLE app SET sql_firewall.guard_checks = 'no_were, union'")
case $out in *'no check named "no_were"'*) ok 'guard_checks: a mistyped name is reported' ;; *) not_ok 'guard_checks: a mistyped name is reported' "$out" ;; esac
sql -c 'ALTER ROLE app RESET sql_firewall.guard_checks' >/dev/null
# refuse QUERY: whatever role ran it
decide() { sql -c "SELECT sql_firewall_$1(dbname, rolename, digest) FROM sql_firewall.statements WHERE convert_from(query, 'UTF8') = '$2'"; sleep 2; }
equals 'refuse' "$(decide refuse 'SELECT v FROM gt WHERE id = ?')" t
equals 'refuse: recorded' "$(row "concat_ws(' ', status, decided_by)" 'SELECT v FROM gt WHERE id = ?')" 'refused postgres'
mode guard
blocked 'refused: blocked in guard' -U app -c 'SELECT v FROM gt WHERE id = 2'
mode enforcing
blocked 'refused: blocked in enforcing' -U app -c 'SELECT v FROM gt WHERE id = 2'
mode disabled
equals 'refuse: then approve' "$(decide approve 'SELECT v FROM gt WHERE id = ?')" t
mode guard
allowed 'refuse: allowed again' -U app -c 'SELECT v FROM gt WHERE id = 2'
mode disabled
sql -c 'SELECT sql_firewall_reset()' >/dev/null

# Templates and parents allow variations of approved queries when enforcing.
mode disabled
sql -c 'SELECT sql_firewall_reset()' >/dev/null
sql -c 'CREATE TABLE tpl (id int, v text, a int, b int, c int, d int)' -c 'GRANT ALL ON tpl TO app' >/dev/null
q() { printf 'SELECT v FROM tpl WHERE %s' "$1"; }
ids() { printf 'SELECT id FROM tpl WHERE %s' "$1"; }
mode learning
for f in 'a = 1' 'a = 1 AND b = 1' 'a = 1 AND c = 1' 'a = 1 AND b = 1 AND d = 1' 'a = 1 AND c = 1 AND d = 1' \
	'a = 1 AND b = 1 AND c = 1' 'a = 1 AND b = 1 AND c = 1 AND d = 1'; do
	sql -U app -c "$(q "$f")" >/dev/null
done
for f in 'a = 1 AND b = 1' 'a = 1 AND c = 1' 'a = 1 AND d = 1'; do sql -U app -c "$(ids "$f")" >/dev/null; done
settle
# approved_on DAYS_AGO QUERY, the query as stored
approved_on() { sql -c "UPDATE sql_firewall.statements SET decided_at = now() - interval '$1 days' WHERE convert_from(query, 'UTF8') = '$2'" >/dev/null; }
sql -c "UPDATE sql_firewall.statements SET decided_at = now() - interval '3 days'" >/dev/null
approved_on 2 "$(q 'a = ? AND b = ? AND c = ?')"
sleep 2
mode disabled
state() { off -c "SELECT state FROM sql_firewall.templates WHERE example LIKE 'SELECT v FROM tpl%'"; }
equals 'template: one confirmation is not enough' "$(state)" 'unconfirmed, 1 of 2'
approved_on 1 "$(q 'a = ? AND b = ? AND c = ? AND d = ?')"
sleep 2
equals 'template: confirmed by two later rules' "$(state)" confirmed
mode enforcing
mode permissive
sql -U app -c "$(q 'a = 2 AND b = 2 AND a = 3')" -c "$(q 'd = 2 AND a = 2')" >/dev/null
equals 'template: reported before a table is enabled' \
	"$(off -c "SELECT count(*) FROM sql_firewall.sql_firewall_recent WHERE reason = 'a template would allow it, if its tables were enabled'")" 1
mode enforcing
blocked 'template: a table must be enabled' -U app -c "$(q 'a = 2 AND d = 2')"
equals 'template: the log says why' "$(grep -c 'no matching rule (template: table not enabled)' /tmp/server.log | grep -c '^[1-9]')" 1
mode disabled
sql -c "UPDATE sql_firewall.objects SET templates = true WHERE name = 'public.tpl'" >/dev/null
sql -c "SELECT sql_firewall_delete(dbname, rolename, digest) FROM sql_firewall.statements WHERE status = 'pending'" >/dev/null
sleep 2
# In permissive what a template would allow is only reported.
mode permissive
sql -U app -c "$(q 'a = 2 AND d = 2')" >/dev/null
equals 'template: would allow, reported' \
	"$(off -c "SELECT count(*) FROM sql_firewall.sql_firewall_recent WHERE reason = 'a template would allow it'")" 1
equals 'template: what it allows is observed, not approved' "$(row status "$(q 'a = ? AND d = ?')")" observed
mode enforcing
allowed 'template: a new combination' -U app -c "$(q 'a = 2 AND d = 2')"
allowed 'template: order does not matter' -U app -c "$(q 'd = 2 AND a = 2')"
blocked 'template: the shared filter is required' -U app -c "$(q 'd = 2')"
blocked 'template: no WHERE' -U app -c 'SELECT v FROM tpl'
blocked 'template: an unsupported filter' -U app -c "$(q "a = 2 AND v = 'x'")"
blocked 'template: a flagged statement' -U app -c "$(q 'a = 2 AND d = 2 OR 1 = 1')"
blocked 'template: another base' -U app -c 'SELECT v, v FROM tpl WHERE a = 2'
mode disabled
equals 'parent: proposed for filters with nothing else in common' \
	"$(sql -c "SELECT parent_possible, shared_filters, rules FROM sql_firewall.templates WHERE example LIKE 'SELECT id FROM tpl%'")" 't|1|3'
mode enforcing
blocked 'parent: not allowed until approved' -U app -c "$(ids 'a = 2')"
mode disabled
out=$(sql -c "SELECT sql_firewall_approve_parent(dbname, rolename, base, '{}') FROM sql_firewall.templates WHERE example LIKE 'SELECT id FROM tpl%'")
case $out in *'not the ones given'*) ok 'parent: only what was looked at' ;; *) not_ok 'parent: only what was looked at' "$out" ;; esac
equals 'parent: approve' "$(sql -c "SELECT sql_firewall_approve_parent(dbname, rolename, base, core) FROM sql_firewall.templates WHERE example LIKE 'SELECT id FROM tpl%'")" t
sleep 2
mode enforcing
allowed 'parent: the shared filters alone' -U app -c "$(ids 'a = 2')"
blocked 'parent: and nothing wider' -U app -c "$(ids 'a = 2 AND b = 2 AND c = 2')"
mode disabled
sql -c "SELECT sql_firewall_refuse(dbname, rolename, digest) FROM sql_firewall.statements WHERE convert_from(query, 'UTF8') = '$(ids 'a = ? AND b = ?')'" >/dev/null
sleep 2
mode enforcing
blocked 'parent: a refusal turns it off' -U app -c "$(ids 'a = 2')"
mode disabled
sql -c "SELECT sql_firewall_refuse(dbname, rolename, digest) FROM sql_firewall.statements WHERE convert_from(query, 'UTF8') = '$(q 'a = ? AND c = ?')'" >/dev/null
sleep 2
mode enforcing
blocked 'template: refusing one rule turns it off' -U app -c "$(q 'a = 2 AND d = 2')"
mode disabled
sql -c 'SELECT sql_firewall_reset()' >/dev/null
# A group too large to form a template from is not judged by a part of it.
sql -U app -c 'SELECT v, v, v FROM tpl WHERE a = 1' >/dev/null
mode learning
sql -U app -c 'SELECT v, v, v FROM tpl WHERE a = 1' >/dev/null
settle
sql -c "INSERT INTO sql_firewall.statements (dbname, rolename, kind, digest, fingerprint_version,
		pg_version, encoding, query, status, base, filters)
	SELECT dbname, rolename, kind, sha256(i::text::bytea), fingerprint_version, pg_version, encoding,
		query, status, base, filters || sha256(i::text::bytea)
	FROM sql_firewall.statements, generate_series(1, 70) i WHERE status = 'approved' AND base IS NOT NULL
		AND convert_from(query, 'UTF8') = 'SELECT v, v, v FROM tpl WHERE a = ?'" >/dev/null
sleep 2
mode disabled
equals 'template: too many rules' "$(sql -c "SELECT state, parent_possible FROM sql_firewall.templates WHERE rules >= 60")" 'too many rules|f'
equals 'reset: parents too' "$(sql -c 'SELECT count(*) FROM sql_firewall.parents')" 0

# A backend keeps encoded names, and must drop them when an object is renamed.
mode disabled
sql -c "CREATE FUNCTION kept() RETURNS int LANGUAGE sql STABLE AS 'SELECT 7'" >/dev/null
mode learning
sql -U app -c 'SELECT kept()' >/dev/null
mode enforcing
out=$(printf '%s\n' 'SELECT kept();' \
	"\\! PGOPTIONS='-c sql_firewall.firewall=disabled' psql -X -q -c 'ALTER FUNCTION kept() RENAME TO renamed'" \
	'SELECT renamed();' | psql -X -q -At -U app 2>&1)
equals 'names: a renamed function is another one' \
	"$(echo "$out" | sed 's/.*Prohibited SQL statement.*/blocked/' | paste -sd ' ')" '7 blocked'
mode disabled
sql -c 'CREATE TABLE kept_t (id int)' -c 'GRANT ALL ON kept_t TO app' >/dev/null
mode learning
sql -U app -c 'SELECT count(*) FROM kept_t' >/dev/null
mode enforcing
out=$(printf '%s\n' 'SELECT count(*) FROM kept_t;' \
	"\\! PGOPTIONS='-c sql_firewall.firewall=disabled' psql -X -q -c 'ALTER TABLE kept_t RENAME TO renamed_t'" \
	'SELECT count(*) FROM renamed_t;' | psql -X -q -At -U app 2>&1)
equals 'names: a renamed table is another one' \
	"$(echo "$out" | sed 's/.*Prohibited SQL statement.*/blocked/' | paste -sd ' ')" '0 blocked'
mode disabled

# emergency_off wins over a role's own mode, in sessions already open.
sql -c 'CREATE ROLE strict LOGIN' -c 'ALTER ROLE strict SET sql_firewall.firewall = enforcing' >/dev/null
settle
printf '%s\n' 'SELECT 41;' \
	"\\! echo 'sql_firewall.emergency_off = on' >>$PGDATA/postgresql.conf && pg_ctl reload -s && sleep 1" \
	'SELECT 41;' \
	"\\! echo 'sql_firewall.emergency_off = off' >>$PGDATA/postgresql.conf && pg_ctl reload -s && sleep 1" \
	'SELECT 41;' >"$PGDATA/off.sql"
out=$(psql -X -q -At -U strict -f "$PGDATA/off.sql" 2>&1)
equals 'emergency_off: overrides the role, then ends' \
	"$(echo "$out" | sed 's/.*Prohibited SQL statement.*/blocked/' | paste -sd ' ')" 'blocked 41 blocked'
out=$(sql -c 'ALTER ROLE strict SET sql_firewall.emergency_off = on')
case $out in *'cannot be changed now'*) ok 'emergency_off: not per role' ;; *) not_ok 'emergency_off: not per role' "$out" ;; esac
rm -f "$PGDATA/off.sql"

# Stored trees, stripped, are what was hashed.
settle
. "$(dirname "$0")/checktrees.sh"
out=$(check_trees "$(dirname "$0")" 2>&1)
case $out in
[1-9]*' trees, 0 that do not hash to their digest') ok "stored trees: $out" ;;
*) not_ok 'stored trees hash to their digests' "$out" ;;
esac

# A rules database that can't represent a name: the saver goes on.
sql -c "CREATE DATABASE latinrules ENCODING 'LATIN1' TEMPLATE template0 LOCALE 'C'" -c 'CREATE TABLE "日" (a int)' >/dev/null
sql -d latinrules -c 'CREATE EXTENSION sql_firewall' >/dev/null
echo "sql_firewall.database = 'latinrules'" >>"$PGDATA/postgresql.conf"
restart
PGOPTIONS='-c sql_firewall.firewall=learning' psql -X -q -c 'SELECT a FROM "日"' >/dev/null
for _ in $(seq 1 50); do
	saved=$(sql -d latinrules -c "SELECT count(*) FROM sql_firewall.objects WHERE strpos(name, 'xe6') > 0 AND columns = '{a}'")
	[ "$saved" = 1 ] && break
	sleep 0.2
done
equals 'LATIN1 rules database: unknown characters are saved' "$saved" 1
equals 'LATIN1 rules database: shown' "$(sql -d latinrules -c "SELECT count(*) FROM sql_firewall.sql_firewall_statements WHERE strpos(query, 'xe6') > 0")" 1
sed -i '/^sql_firewall.database = /d' "$PGDATA/postgresql.conf"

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
