# Runs inside the test container: prints "digest<TAB>statement" for xver.sql.
set -eu
PATH="$(pg_config --bindir):$PATH"
export PGDATA=/tmp/data PGHOST=/tmp
initdb -A trust >/dev/null
cat >>$PGDATA/postgresql.conf <<CONF
shared_preload_libraries = 'sql_firewall'
sql_firewall.log_decisions = on
listen_addresses = ''
unix_socket_directories = '/tmp'
CONF
pg_ctl start -s -w -l /tmp/log
PGOPTIONS='-c sql_firewall.firewall=learning' \
	psql -X -q -d postgres -v ON_ERROR_STOP=1 -f /src/test/xver.sql >/dev/null
sed -n 's/.*sql_firewall decision: [^,]*, query, digest \([0-9a-f-]*\)[^:]*: \(.*\)/\1\t\2/p' /tmp/log
pg_ctl stop -s -m immediate
