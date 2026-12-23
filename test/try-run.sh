# Runs inside the test image as postgres; see try.sh.
set -eu
PATH="$(pg_config --bindir):$PATH"
export PGDATA=/tmp/d PGHOST=/tmp
initdb -A trust >/dev/null
printf "shared_preload_libraries = 'sql_firewall'\nsql_firewall.log_decisions = on\nlisten_addresses = ''\nunix_socket_directories = '/tmp'\n" >>"$PGDATA/postgresql.conf"
pg_ctl start -s -w -l /tmp/log
psql -X -q -d postgres -c 'create extension sql_firewall'	# holds the rules
run() {	# mode
	psql -X -q -d postgres -c 'drop database if exists try' -c 'create database try' >/dev/null 2>&1
	echo "--- $1" >>/tmp/log
	PGOPTIONS="-c sql_firewall.firewall=$1" psql -X -q -d try -f /try/try.sql >/dev/null 2>&1 || true
}
run learning
sleep 3				# learned rules take a moment to load
run permissive		# reports every miss and lets the file go on
sed -n '/^--- permissive/,$s/^.*LOG:  sql_firewall decision: \(no [a-z]*\|rules not loaded\), \([a-z]*\), digest [0-9a-f-]*: /\1 (\2): /p' \
	/tmp/log >/tmp/missed
echo "$(wc -l </tmp/missed) statements were not recognised"
sort /tmp/missed | uniq -c | head -n 30 | cut -c1-200
pg_ctl stop -s -m immediate
