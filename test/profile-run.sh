# Runs inside the test container as postgres; see profile.sh.
set -eu
PATH="$(pg_config --bindir):$PATH"
export PGDATA=/tmp/prof PGHOST=/tmp PGDATABASE=postgres
initdb -A trust >/dev/null
cat >>"$PGDATA/postgresql.conf" <<CONF
shared_preload_libraries = 'sql_firewall'
listen_addresses = ''
unix_socket_directories = '/tmp'
include = 'mode.conf'
CONF
mode() {
	echo "sql_firewall.firewall = '$1'" >"$PGDATA/mode.conf"
	pg_ctl reload -s
	sleep 1
}
echo "sql_firewall.firewall = 'disabled'" >"$PGDATA/mode.conf"
pg_ctl start -s -w -l /tmp/log
psql -X -q -c 'create extension sql_firewall'
pgbench -i -q -s 10 >/dev/null 2>&1
load=-S
[ -z "$SCRIPT" ] || load="-f /src/test/$SCRIPT"
if [ "$LEARN" = 1 ]; then
	mode learning
	pgbench -n $load -s 10 -M "$PROTOCOL" -t 200 >/dev/null
	sleep 3
fi
mode "$MODE"

pgbench -n $load -s 10 -M "$PROTOCOL" -c "$CLIENTS" -j "$CLIENTS" -T 16 >/tmp/bench 2>/dev/null &
sleep 3
pids=$(PGOPTIONS="-c sql_firewall.firewall=disabled" psql -X -At -c "select string_agg(pid::text, ',') from pg_stat_activity where application_name = 'pgbench'")
perf record -q -e cpu-clock:u -F 999 --user-callchains --call-graph=dwarf,4096 -p "$pids" -o /tmp/perf.data -- sleep 10
wait
sed -n 's/^tps = \([0-9.]*\).*/tps while profiled: \1/p' /tmp/bench
perf script -i /tmp/perf.data >"/out/$MODE.perf"
perf report -i /tmp/perf.data --no-children -g none --percent-limit 0.5 2>/dev/null >"/out/$MODE.txt"
perf report -i /tmp/perf.data --children -g none --percent-limit 1 2>/dev/null >"/out/$MODE.children.txt"
pg_ctl stop -s -m fast
