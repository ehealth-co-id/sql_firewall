# Runs inside the test image as postgres.
PATH="$(pg_config --bindir):$PATH"
export PGHOST=/tmp PGDATABASE=postgres
P=/tmp/p S=/tmp/s
q() { psql -AXqt -v ON_ERROR_STOP=1 "$@" 2>&1; }
is() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: want '$3', got '$2'"; fi; }
now() { date +%s%3N; }
allowed() { q -p ${2:-5432} -c "SELECT fwtable.allowed('$1')"; }
# until KEY STATE [PORT]: milliseconds until the key is in that state
until_is() {
	t0=$(now)
	while [ "$(allowed $1 ${3:-5432})" != "$2" ]; do
		[ $(($(now) - t0)) -gt 20000 ] && { echo timeout; return; }
		sleep 0.05
	done
	echo $(($(now) - t0))
}
saved() { q -p ${2:-5432} -c "SELECT count(*) FROM fwtable.rules WHERE key LIKE '$1'"; }
start() { pg_ctl -D $P -s -w -l /tmp/p.log start; }
sstart() { pg_ctl -D $S -o "-p 5433 $1" -s -w -l /tmp/s.log start; }
killpg() { pm=$(head -1 $1/postmaster.pid); kill -9 $pm $(cat /proc/$pm/task/$pm/children); sleep 2; }

initdb -D $P -A trust >/dev/null
cat >>$P/postgresql.conf <<C
shared_preload_libraries = 'fwtable'
unix_socket_directories = '/tmp'
listen_addresses = ''
C
start
is 'extension missing is logged' "$(q -c 'CREATE SCHEMA tmp' >/dev/null; grep -c 'has no fwtable.rules' /tmp/p.log)" 1
q -c 'CREATE SCHEMA fwtable' -c 'CREATE EXTENSION fwtable' >/dev/null
until_is a blocked >/dev/null

echo '-- 1: learning needs no write in the user transaction'
q -c 'BEGIN READ ONLY' -c "SELECT fwtable.learn('ro')" -c 'COMMIT' >/dev/null
q -c 'BEGIN' -c "SELECT fwtable.learn('rb')" -c 'ROLLBACK' >/dev/null
echo "     ms until allowed: $(until_is ro allowed), $(until_is rb allowed)"
is 'read-only and rolled-back are saved' "$(saved ro)$(saved rb)" 11

echo '-- 2: 16 clients, 5000 new rules'
lsn=$(q -c 'SELECT pg_current_wal_lsn()'); t0=$(now)
for c in $(seq 0 15); do seq $c 16 4999 | sed "s/.*/SELECT fwtable.learn(rpad('n&', 300, 'x'));/" | psql -Xqt >/dev/null & done; wait
t1=$(now)
for i in $(seq 1 200); do [ "$(saved 'n%')" = 5000 ] && break; sleep 0.1; done
is 'none lost' "$(saved 'n%')" 5000
echo "     learn calls $((t1 - t0)) ms, all saved after $(($(now) - t0)) ms, WAL $(q -c "SELECT pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_lsn(), '$lsn'))")"

echo '-- 4: delete'
q -c 'BEGIN' -c "DELETE FROM fwtable.rules WHERE key='ro'" -c 'ROLLBACK' >/dev/null; sleep 2
is 'rolled-back delete changes nothing' "$(allowed ro)" allowed
q -c "DELETE FROM fwtable.rules WHERE key='ro'" >/dev/null
echo "     ms until a committed delete blocks: $(until_is ro blocked)"
q -c "INSERT INTO fwtable.rules VALUES ('adm')" >/dev/null
echo "     ms until an approval allows: $(until_is adm allowed)"

echo '-- 5: delete while others learn'
( seq 1 3000 | sed "s/.*/SELECT fwtable.learn('r&');/" | psql -Xqt >/dev/null ) &
bad=0
for i in $(seq 1 20); do
	q -c "SELECT fwtable.learn('k$i')" >/dev/null
	until_is k$i allowed >/dev/null
	q -c "DELETE FROM fwtable.rules WHERE key='k$i'" >/dev/null
done
wait; sleep 3
is 'no deleted rule came back' "$(saved 'k%')" 0

echo '-- 3: crash while learning'
( seq 1 20000 | sed "s/.*/SELECT fwtable.learn('c&');/" | psql -Xqt >/dev/null 2>&1 ) &
sleep 1; killpg $P; wait; start
until_is rb allowed >/dev/null
is 'committed rules intact after kill -9' "$(allowed rb) $(allowed ro) $(saved 'n%')" 'allowed blocked 5000'
q -c "DELETE FROM fwtable.rules WHERE key ~ '^[crn][0-9]'" >/dev/null

echo '-- one rule that cannot be saved'
( echo "BEGIN; INSERT INTO fwtable.rules VALUES ('dup');"; sleep 16; echo 'ROLLBACK;' ) | psql -Xq >/dev/null &
sleep 1; q -c "SELECT fwtable.learn('dup')" >/dev/null; sleep 13
is 'open approval: other rules still allowed' "$(allowed rb)" allowed
wait
q -c 'ALTER DATABASE postgres SET default_transaction_read_only = on' >/dev/null
w=$(q -c "SELECT string_agg(pid::text, ' ') FROM pg_stat_activity WHERE backend_type LIKE 'fwtable%'")
for p in $w; do q -c "SELECT pg_terminate_backend($p)" >/dev/null; done
sleep 6; q -c "SELECT fwtable.learn('readonly')" >/dev/null; sleep 13
is 'read-only default: other rules still allowed' "$(allowed rb)" allowed
PGOPTIONS='-c default_transaction_read_only=off' q -c 'ALTER DATABASE postgres RESET default_transaction_read_only' >/dev/null
is 'the rule is saved once writes work' "$(until_is readonly allowed >/dev/null; allowed readonly)" allowed

echo '-- table lock'
( echo 'BEGIN; LOCK fwtable.rules;'; sleep 15; echo 'COMMIT;' ) | psql -Xq >/dev/null &
sleep 13; is 'lock, nothing to save: still allowed' "$(allowed rb)" allowed; wait
( echo 'BEGIN; LOCK fwtable.rules;'; sleep 15; echo 'COMMIT;' ) | psql -Xq >/dev/null &
sleep 1; q -c "SELECT fwtable.learn('locked')" >/dev/null; sleep 12
is 'lock, a rule waiting: still allowed' "$(allowed rb)" allowed; wait
is 'saved after the lock' "$(until_is locked allowed >/dev/null; allowed locked)" allowed

echo '-- second database'
q -c 'CREATE DATABASE other' >/dev/null
for f in 'learn(text) RETURNS boolean' 'allowed(text) RETURNS text'; do
	n=${f%%(*}; q -d other -c "CREATE FUNCTION $f STRICT LANGUAGE C AS '\$libdir/fwtable', 'fwtable_$n'" >/dev/null
done
q -d other -c "SELECT learn('elsewhere')" >/dev/null
is 'another database learns and checks' "$(until_is elsewhere allowed >/dev/null; q -d other -c "SELECT allowed('elsewhere')")" allowed

echo '-- startup window'
pg_ctl -D $P -s -m fast stop; start
echo "     first answer: $(allowed rb); ms from accepting connections to loaded: $(until_is rb allowed)"

echo '-- no free worker slot'
pg_ctl -D $P -s -m fast restart -l /tmp/p.log -o '-c max_worker_processes=0'; sleep 2
is 'no worker slot: not loaded' "$(allowed rb)" 'not loaded'
echo "     log: $(grep -m1 -o 'too many background workers.*\|out of background worker slots.*' /tmp/p.log)"
pg_ctl -D $P -s -m fast restart -l /tmp/p.log -o '-c max_worker_processes=8'
until_is rb allowed >/dev/null

echo '-- dead worker'
q -c "INSERT INTO fwtable.rules VALUES ('dead')" >/dev/null; until_is dead allowed >/dev/null
w=$(q -c "SELECT pid FROM pg_stat_activity WHERE backend_type = 'fwtable loader'")
kill -STOP $w
q -c "DELETE FROM fwtable.rules WHERE key='dead'" >/dev/null
echo "     stuck worker: deleted rule still '$(allowed dead)' at once; ms until blocked as stale: $(until_is dead stale)"
kill -CONT $w
is 'worker resumes' "$(until_is dead blocked >/dev/null; allowed dead)" blocked
q -c "SELECT pg_terminate_backend($w)" >/dev/null
echo "     terminated worker: ms until it serves a new approval: $(q -c "INSERT INTO fwtable.rules VALUES ('again')" >/dev/null; until_is again allowed)"

echo '-- 6: standby'
pg_basebackup -D $S -R; sstart ''
is 'standby loads' "$(until_is rb allowed 5433 >/dev/null; allowed rb 5433)" allowed
q -c "DELETE FROM fwtable.rules WHERE key='adm'" >/dev/null
echo "     ms until a delete blocks on the standby: $(until_is adm blocked 5433)"
pg_ctl -D $S -s -m fast stop; sstart ''
is 'standby after restart' "$(until_is rb allowed 5433 >/dev/null; allowed rb 5433)" allowed

echo '-- 7: synchronous standby down'
q -c "ALTER SYSTEM SET synchronous_standby_names='*'" -c 'SELECT pg_reload_conf()' >/dev/null; sleep 2
pg_ctl -D $S -s -m fast stop
timeout 3 psql -Xqc "DELETE FROM fwtable.rules WHERE key='again'" >/dev/null 2>&1
is 'delete waits' $? 124
is 'the rule stays allowed while the delete waits' "$(allowed again)" allowed
q -c "SELECT fwtable.learn('nosync')" >/dev/null; sleep 12
is 'worker keeps refreshing, learning saved' "$(allowed nosync)" allowed
q -c 'ALTER SYSTEM RESET synchronous_standby_names' -c 'SELECT pg_reload_conf()' >/dev/null

echo '-- promotion'
sstart ''; until_is nosync allowed 5433 >/dev/null
pg_ctl -D $S -s -w promote
q -p 5433 -c "SELECT fwtable.learn('promoted')" >/dev/null
is 'learns after promotion, no restart' "$(until_is promoted allowed 5433 >/dev/null; allowed promoted 5433)" allowed
pg_ctl -D $S -s -m fast stop

echo '-- 8: standby without the library'
rm -rf $S; pg_basebackup -D $S -R; sstart "-c shared_preload_libraries="
q -c "INSERT INTO fwtable.rules VALUES ('nolib')" >/dev/null; sleep 2
is 'table design: replication continues' "$(saved nolib 5433)" 1
pg_ctl -D $S -s -m fast stop

echo '-- 9: wrong database'
pg_ctl -D $P -s -m fast restart -l /tmp/p.log -o "-c fwtable.database=nope"
sleep 12
is 'wrong database: blocks' "$(allowed rb)" 'not loaded'
echo "     connection errors in 12 s: $(grep -c 'database "nope" does not exist' /tmp/p.log), server up: $(q -c 'SELECT 1')"
pg_ctl -D $P -s -m fast restart -l /tmp/p.log -o "-c fwtable.database=postgres"

echo '-- 10: dump and restore'
until_is rb allowed >/dev/null
q -c 'CREATE DATABASE copy' >/dev/null
( echo 'CREATE SCHEMA fwtable;'; pg_dump -d postgres --extension=fwtable 2>/dev/null || pg_dump -d postgres ) | psql -Xq -d copy >/dev/null 2>&1
is 'rules are dumped' "$(q -d copy -c 'SELECT count(*) FROM fwtable.rules')" "$(q -c 'SELECT count(*) FROM fwtable.rules')"
pg_ctl -D $P -s -m fast stop

echo '-- 8b: current extension, standby without the library'
rm -rf $P $S; initdb -D $P -A trust >/dev/null
cat >>$P/postgresql.conf <<C
shared_preload_libraries = 'sql_firewall'
unix_socket_directories = '/tmp'
listen_addresses = ''
C
start; pg_basebackup -D $S -R; sstart "-c shared_preload_libraries="
q -c 'CREATE EXTENSION sql_firewall' -c 'SELECT sql_firewall_reset()' >/dev/null; sleep 3
if pg_ctl -D $S status >/dev/null; then echo 'FAIL custom WAL standby is still up'
else echo "ok   custom WAL: standby stops: $(grep -m1 -o 'resource manager with ID [0-9]* not registered' /tmp/s.log)"; fi
grep -E 'PANIC|TRAP' /tmp/p.log || true
