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
	# a statement may have crashed the server, which takes a moment to recover
	timeout 60 sh -c 'until pg_isready -q -d regression; do sleep 0.2; done'
	PG_ABS_SRCDIR=/tmp/regress PG_ABS_BUILDDIR=/tmp PG_LIBDIR=/tmp PG_DLSUFFIX=.so \
		timeout 120 psql -X -q -d regression -f "sql/$f.sql" >/dev/null 2>&1 || true
done
# one line each, with the risks and uses that follow on lines of their own
awk '/LOG:  sql_firewall decision: / {
		if (line) print line
		sub(/^.*LOG:  sql_firewall decision: [^,]*, /, ""); line = $0; detail = 0; next }
	/DETAIL:  (Risks|Uses): / && line { sub(/^.*DETAIL:  /, ""); line = line " " $0; detail = 1; next }
	/^\tUses: / && detail { sub(/^\t/, ""); line = line " " $0; next }
	{ if (line) print line; line = ""; detail = 0 }
	END { if (line) print line }' /tmp/log >/out/decisions
pg_ctl stop -s -m immediate
