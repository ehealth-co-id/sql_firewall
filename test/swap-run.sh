# Runs inside the test container as postgres; see swap.sh.
set -u
PATH="$(pg_config --bindir):$PATH"
export PGDATA=/tmp/swapdata PGHOST=/tmp PGDATABASE=postgres
lib=$(pg_config --pkglibdir)
failures=0
sql() { psql -X -q -At -v ON_ERROR_STOP=1 "$@" 2>&1; }
ok() { printf 'ok   %s\n' "$1"; }
not_ok() { printf 'FAIL %s\n     %s\n' "$1" "$2"; failures=$((failures + 1)); }
equals() { if [ "$2" = "$3" ]; then ok "$1"; else not_ok "$1" "expected '$3', got '$2'"; fi; }
# has NAME TEXT PATTERN
has() { case $2 in *"$3"*) ok "$1" ;; *) not_ok "$1" "no '$3' in '$2'" ;; esac; }
allowed() { name=$1; shift; if out=$(sql -U app "$@"); then ok "$name"; else not_ok "$name" "$out"; fi; }
blocked() { name=$1; shift
	if out=$(sql -U app "$@"); then not_ok "$name" "was allowed: $out"; else has "$name" "$out" 'Prohibited SQL statement'; fi; }
swap() { cp "/modules/$1.so" "$lib/new.so" && mv "$lib/new.so" "$lib/sql_firewall_rules.so"; }
mode() { sql -c "ALTER ROLE app SET sql_firewall.firewall = '$1'" >/dev/null; }
# until what was learned or decided is saved and loaded again
wait_saved() { sleep 3; }

initdb -A trust -E UTF8 >/dev/null
cat >>"$PGDATA/postgresql.conf" <<CONF
shared_preload_libraries = 'sql_firewall'
unix_socket_directories = '/tmp'
listen_addresses = ''
logging_collector = off
CONF
rm -f "$lib/sql_firewall_rules.so"
pg_ctl start -s -w -l /tmp/swap.log || { cat /tmp/swap.log; exit 1; }
started=$(sql -c 'SELECT pg_postmaster_start_time()')
sql <<SQL
CREATE EXTENSION sql_firewall;
CREATE ROLE app LOGIN;
CREATE DOMAIN positive AS int;
CREATE TABLE t (i int, b bigint, s smallint, n numeric, v varchar(20), x text, c char(5), d date, u uuid, p positive, k name);
CREATE TABLE t2 (i int, b bigint);
INSERT INTO t (i) SELECT generate_series(1, 20000);
ANALYZE t;
GRANT ALL ON t, t2 TO app;
SQL
for _ in $(seq 1 100); do
	[ "$(sql -c 'SELECT rules_loaded FROM sql_firewall_status()')" = t ] && break
	sleep 0.1
done

# ---------------- what serves which session ----------------
blocking="SELECT blocking_checks FROM sql_firewall_status()"
export PGOPTIONS="-c sql_firewall.guard_checks=has_limit"
equals 'no module: its check is unresolved' "$(sql -c "$blocking" 2>&1 | tail -1)" unresolved_check
has 'no module: the log says so' "$(cat /tmp/swap.log)" 'sql_firewall has no rules module'
swap limit
equals 'swapped in: a new session has it' "$(sql -c "$blocking" | tail -1)" has_limit
equals 'an open session keeps the module, a new one has the next' \
	"$(sql -c "$blocking" -c "\\! cp /modules/allow.so $lib/n.so; mv $lib/n.so $lib/sql_firewall_rules.so; psql -XqAt -c '$blocking'" -c "$blocking" | tr '\n' ' ')" \
	'has_limit unresolved_check has_limit '
swap limit
equals 'an open session keeps it when it is removed' \
	"$(sql -c "$blocking" -c "\\! rm $lib/sql_firewall_rules.so" -c "$blocking" | tr '\n' ' ')" 'has_limit has_limit '
equals 'removed: back to none' "$(sql -c "$blocking" | tail -1)" unresolved_check

# ---------------- files that can't be used ----------------
parallel="SET debug_parallel_query = on"
[ "$(pg_config --version | sed 's/[^0-9]*\([0-9]*\).*/\1/')" -ge 16 ] || parallel="SET force_parallel_mode = on"
for bad in short text other abi many; do
	: >/tmp/swap.log
	swap $bad
	equals "$bad: not used, statements run" "$(sql -c "$blocking" -c 'SELECT 1' | tail -2 | tr '\n' ' ')" 'unresolved_check 1 '
	has "$bad: the log says why" "$(cat /tmp/swap.log)" 'sql_firewall cannot use'
	swap limit
	equals "$bad: parallel query in a session opened before" \
		"$(sql -c "$blocking" -c "\\! cp /modules/$bad.so $lib/n.so; mv $lib/n.so $lib/sql_firewall_rules.so" -c "$parallel" \
		   -c 'SET parallel_setup_cost = 0' -c 'SET parallel_tuple_cost = 0' -c 'SET min_parallel_table_scan_size = 0' \
		   -c 'SELECT count(*) FROM t' | tr '\n' ' ')" 'has_limit 20000 '
done
swap renamed
equals 'undone and replaced by one with another new check' "$(PGOPTIONS='-c sql_firewall.guard_checks=other' sql -c "$blocking" | tail -1)" other
swap limit
equals 'and back' "$(sql -c "$blocking" | tail -1)" has_limit

# A file cut short anywhere must not crash the server, as opening it can.
size=$(stat -c %s /modules/allow.so)
cut=0
for part in 0 1 63 64 65 $(seq 100 $((size / 30)) "$size") $((size - 64)) $((size - 1)); do
	head -c "$part" /modules/allow.so >"$lib/n.so" && mv "$lib/n.so" "$lib/sql_firewall_rules.so"
	[ "$(sql -c "$blocking" | tail -1)" = unresolved_check ] || cut="$cut $part"
done
equals 'cut short anywhere: not used' "$cut" 0
equals 'and no crash' "$(grep -c 'terminated by signal' /tmp/swap.log)" 0
unset PGOPTIONS

# ---------------- checks of a module ----------------
swap limit
sql -c "ALTER ROLE app SET sql_firewall.guard_checks = 'has_limit'" >/dev/null
mode guard
blocked 'guard: a check of the module blocks' -c 'SELECT i FROM t LIMIT 1'
allowed 'guard: what it does not fire on runs' -c 'SELECT i FROM t WHERE i = 3'
wait_saved
equals 'the saver knows its name' "$(sql -c "SELECT DISTINCT checks FROM sql_firewall.statements WHERE status = 'pending'")" '{has_limit,unknown_table}'
equals 'so does the count' "$(sql -c "SELECT count FROM sql_firewall.sql_firewall_checks WHERE \"check\" = 'has_limit'")" 1
rm "$lib/sql_firewall_rules.so"
sql -c "ALTER ROLE app SET sql_firewall.guard_checks = 'unknown_table, no_where'" >/dev/null
blocked 'guard: the same for a check that every module has' -c 'SELECT i FROM t WHERE i = 3'
sql -c 'ALTER ROLE app RESET sql_firewall.guard_checks' >/dev/null
# known, so that the default checks have nothing to say
sql -c "INSERT INTO sql_firewall.objects (dbname, rolename, action, name) VALUES ('postgres', 'app', 'select', 'public.t')" >/dev/null
wait_saved
allowed 'guard: its default checks need no module' -c 'SELECT i FROM t WHERE i = 3 OR 1 = 1'
blocked 'guard: and still block without it' -c 'SELECT i FROM t2'
wait_saved
row="SELECT concat_ws(' ', checks, traits) FROM sql_firewall.statements WHERE convert_from(query, 'UTF8') LIKE '%OR%'"
equals 'without the module: marked unassessed' "$(sql -c "$row")" '{} {unassessed}'
swap report
allowed 'seen again with the module' -c 'SELECT i FROM t WHERE i = 3 OR 1 = 1'
wait_saved
equals 'assessed after all' "$(sql -c "$row")" '{constant_or} {}'
rm "$lib/sql_firewall_rules.so"
mode learning
allowed 'learning without the module' -c 'SELECT i, i FROM t WHERE i = 3 OR 1 = 1'
wait_saved
equals 'learned as unassessed' "$(sql -c "SELECT status, checks, traits FROM sql_firewall.statements WHERE convert_from(query, 'UTF8') LIKE 'SELECT i, i %'")" 'approved|{}|{unassessed}'
mode guard
sql -c "ALTER ROLE app SET sql_firewall.guard_checks = 'has_limit'" >/dev/null
blocked 'guard: without the module everything without a rule is blocked' -c 'SELECT i FROM t WHERE i = 3'
sql -c "ALTER ROLE app RESET sql_firewall.guard_checks" -c 'SELECT sql_firewall_reset()' >/dev/null

# ---------------- a list also allows one item ----------------
# learned|asked|A allowed, B blocked
cat >/tmp/cases <<'SQL'
SELECT 1 a, i FROM t WHERE i IN (1, 2)|SELECT 1 a, i FROM t WHERE i = 3|A
SELECT 2 a, i FROM t WHERE b IN (1, 2)|SELECT 2 a, i FROM t WHERE b IN (3)|A
SELECT i, b FROM t WHERE b IN (1, 2)|SELECT i, b FROM t WHERE b = 3|A
SELECT i, s FROM t WHERE s IN (1, 2)|SELECT i, s FROM t WHERE s = 3|A
SELECT i, n FROM t WHERE n IN (1, 2)|SELECT i, n FROM t WHERE n = 3|A
SELECT i, n, n FROM t WHERE n IN (1.5, 2.5)|SELECT i, n, n FROM t WHERE n = 3.5|A
SELECT i, v FROM t WHERE v IN ('a', 'b')|SELECT i, v FROM t WHERE v = 'c'|A
SELECT i, v, v FROM t WHERE v IN ('a'::text, 'b'::text)|SELECT i, v, v FROM t WHERE v = 'c'::text|A
SELECT i, x FROM t WHERE x IN ('a', 'b')|SELECT i, x FROM t WHERE x = 'c'|A
SELECT i, c FROM t WHERE c IN ('a', 'b')|SELECT i, c FROM t WHERE c = 'c'|A
SELECT i, d FROM t WHERE d IN ('2026-01-01', '2026-01-02')|SELECT i, d FROM t WHERE d = '2026-01-03'|A
SELECT i, u FROM t WHERE u IN ('00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000002')|SELECT i, u FROM t WHERE u = '00000000-0000-0000-0000-000000000003'|A
SELECT i, p FROM t WHERE p IN (1, 2)|SELECT i, p FROM t WHERE p = 3|A
SELECT i, k FROM t WHERE k IN ('a', 'b')|SELECT i, k FROM t WHERE k = 'c'|A
SELECT i, x, x FROM t WHERE lower(x) IN ('a', 'b')|SELECT i, x, x FROM t WHERE lower(x) = 'c'|A
SELECT i, b, x FROM t WHERE i NOT IN (1, 2)|SELECT i, b, x FROM t WHERE i <> 3|A
SELECT b, i FROM t WHERE i IN (1, 2) AND v IN ('a', 'b')|SELECT b, i FROM t WHERE i = 3 AND v = 'c'|A
SELECT b, s FROM t WHERE i IN (1, 2) AND v = 'a'|SELECT b, s FROM t WHERE v = 'c' AND i = 3|A
SELECT t.b, t.n FROM t JOIN t2 ON t.i = t2.i WHERE t2.b IN (1, 2)|SELECT t.b, t.n FROM t JOIN t2 ON t.i = t2.i WHERE t2.b = 3|A
SELECT i FROM t2 WHERE i IN (SELECT i FROM t WHERE b IN (1, 2))|SELECT i FROM t2 WHERE i IN (SELECT i FROM t WHERE b = 3)|A
DELETE FROM t WHERE b IN (-1, -2)|DELETE FROM t WHERE b = -3|A
UPDATE t SET b = 1 WHERE i IN (-1, -2)|UPDATE t SET b = 1 WHERE i = -3|A
PREPARE q(bigint, bigint) AS SELECT s, i FROM t WHERE b IN ($1, $2); EXECUTE q(1, 2)|PREPARE q(bigint) AS SELECT s, i FROM t WHERE b = $1; EXECUTE q(1)|A
PREPARE q AS SELECT s, v FROM t WHERE v IN ($1, $2); EXECUTE q('a', 'b')|PREPARE q AS SELECT s, v FROM t WHERE v = $1; EXECUTE q('a')|A
SELECT s, b FROM t WHERE i = 1|SELECT s, b FROM t WHERE i IN (1, 2)|B
SELECT s, n FROM t WHERE i IN (1, 2)|SELECT s, n FROM t WHERE i = 3 OR 1 = 1|B
SELECT s, x FROM t WHERE i IN (1, 2)|SELECT s, x, v FROM t WHERE i = 3|B
SELECT s, d FROM t WHERE i IN (1, 2)|SELECT s, d FROM t WHERE b = 3|B
SELECT s, u FROM t WHERE i IN (1, 2)|SELECT s, u FROM t WHERE i = b|B
SELECT s, u, i FROM t WHERE i IN (1, 2)|SELECT s, u, i FROM t WHERE i > 3|B
SELECT s, k FROM t WHERE i IN (1, 2)|SELECT s, k FROM t WHERE i <> 3|B
SELECT s, c, i FROM t WHERE i IN (1, 2)|SELECT s, c, i FROM t WHERE i = 3 UNION SELECT s, c, i FROM t|B
SELECT s, i, current_setting('work_mem') FROM t WHERE i IN (1, 2)|SELECT s, i, current_setting('work_mem') FROM t WHERE i = 1|B
SELECT i, i, i FROM t2 WHERE i IN (1, 2)|SELECT i, i, i FROM t WHERE i = 3|B
SQL
run() { psql -X -q -At -U app -v ON_ERROR_STOP=1 -c "$1" 2>&1; }
mode learning
while IFS='|' read -r learned asked expected; do
	out=$(run "$learned" </dev/null) || not_ok "learn: $learned" "$out"
done </tmp/cases
allowed 'learn: one to be refused' -c 'SELECT n, n FROM t WHERE i IN (1, 2)'
wait_saved
sql -c "SELECT sql_firewall_refuse(dbname, rolename, digest) FROM sql_firewall.statements WHERE convert_from(query, 'UTF8') LIKE 'SELECT n, n %'" >/dev/null
wait_saved
# check NAME EXPECTED-FOR-A
check() {
	while IFS='|' read -r learned asked expected; do
		[ "$expected" = A ] && expected=$2
		out=$(run "$asked" </dev/null) && got=A || got=B
		if [ "$got" = "$expected" ]; then ok "$1: $asked"; else not_ok "$1: $asked" "expected $expected: $out"; fi
	done </tmp/cases
}
mode enforcing
swap report
: >/tmp/swap.log
check 'report only' B
equals 'report only: each is logged' "$(grep -c 'LOG:  sql_firewall: a similar rule would allow it' /tmp/swap.log)" "$(grep -c '|A$' /tmp/cases)"
swap allow
check 'allow' A
blocked 'a refused list stops it' -c 'SELECT n, n FROM t WHERE i = 3'
mode permissive
sql -c "DELETE FROM sql_firewall.statements WHERE status IN ('pending', 'observed')" >/dev/null
sql -c "SELECT sql_firewall_delete(dbname, rolename, digest) FROM sql_firewall.sql_firewall_statements WHERE status IN ('pending', 'observed')" >/dev/null
: >/tmp/swap.log
allowed 'permissive runs it' -c 'SELECT 1 a, i FROM t WHERE i = 3'
has 'permissive reports it' "$(cat /tmp/swap.log)" 'a similar rule would allow it'
rm "$lib/sql_firewall_rules.so"
mode enforcing
blocked 'without the module, as before' -c 'SELECT 1 a, i FROM t WHERE i = 3'

equals 'the server never restarted' "$(sql -c 'SELECT pg_postmaster_start_time()')" "$started"
pg_ctl stop -s -m fast
# from the sanitizers, if the server was built with them
for report in $(grep -l 'sql_firewall\|/build/' /tmp/reports/* 2>/dev/null | head -n 3); do
	not_ok 'sanitizer report' "$(head -n 30 "$report")"
done
if [ "$failures" -ne 0 ]; then echo "swap: $failures failed"; exit 1; fi
echo 'swap: all passed'
