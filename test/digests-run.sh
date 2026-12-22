# Runs inside the test image as postgres; see digests.sh.
set -eu
PATH="$(pg_config --bindir):$PATH"
export PGDATA=/tmp/d PGHOST=/tmp
initdb -A trust >/dev/null
cat >>"$PGDATA/postgresql.conf" <<CONF
shared_preload_libraries = 'sql_firewall'
sql_firewall.firewall = 'permissive'
sql_firewall.log_decisions = on
listen_addresses = ''
unix_socket_directories = '/tmp'
fsync = off
autovacuum = off
CONF
pg_ctl start -s -w -l /tmp/log
psql -q -d postgres -c 'create database regression'
cp -r /regress /tmp/regress
# end the statement on the server too: killing psql leaves it running
export PGOPTIONS='-c statement_timeout=20s -c lock_timeout=5s'
cd /tmp/regress
for f in $(sed -n 's/^test: //p' parallel_schedule); do
	[ -f "sql/$f.sql" ] || continue
	PG_ABS_SRCDIR=/tmp/regress PG_ABS_BUILDDIR=/tmp PG_LIBDIR=/tmp PG_DLSUFFIX=.so \
		timeout 120 psql -X -q -d regression -f "sql/$f.sql" >/dev/null 2>&1 || true
done
sed -n 's/^.*LOG:  sql_firewall decision: [^,]*, \([a-z]*\), digest \([0-9a-f-]*\): /\1 \2 /p' /tmp/log >/out/decisions
pg_ctl stop -s -m immediate
