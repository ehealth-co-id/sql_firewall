# Runs inside the test container as postgres; see trees.sh.
set -u
PATH="$(pg_config --bindir):$PATH"
export PGDATA=/tmp/t PGHOST=/tmp PGDATABASE=postgres
failures=0
ok() { printf 'ok   %s\n' "$1"; }
not_ok() { printf 'FAIL %s\n     %s\n' "$1" "$2"; failures=$((failures + 1)); }
equals() { if [ "$2" = "$3" ]; then ok "$1"; else not_ok "$1" "expected '$3', got '$2'"; fi; }
admin() { PGOPTIONS='-c sql_firewall.firewall=disabled' psql -X -q -At -v ON_ERROR_STOP=1 "$@" 2>&1; }
app() { psql -X -q -At -U app "$@" 2>&1; }
# trees made while running these statements in one session
made() {
	for q; do printf '%s;\n' "$q"; done |
		PGOPTIONS='-c client_min_messages=debug2' psql -X -q -At -U app 2>&1 |
		grep -c 'sql_firewall keeps a tree'
}
# the length of the tree of the statement like $1, or "none" while it has none
tree_of() {
	admin -c "SELECT coalesce(length(tree)::text, 'none') FROM sql_firewall.statements
		WHERE convert_from(query, 'UTF8') LIKE '$1'"
}
wait_saved() { sleep 3; }
mode() { admin -c "ALTER ROLE app SET sql_firewall.firewall = '$1'" >/dev/null; }

initdb -A trust -E UTF8 >/dev/null
cat >>"$PGDATA/postgresql.conf" <<CONF
shared_preload_libraries = 'sql_firewall'
sql_firewall.max = 50000
sql_firewall.query_size = 1024
unix_socket_directories = '/tmp'
listen_addresses = ''
fsync = off
CONF
pg_ctl start -s -w -l /tmp/log || { cat /tmp/log; exit 1; }
admin <<SQL >/dev/null
CREATE EXTENSION sql_firewall;
CREATE ROLE app LOGIN;
CREATE TABLE t (i int PRIMARY KEY, v text);
GRANT ALL ON t TO app;
SQL
wait_saved
equals 'a new installation is 1.1' "$(admin -c "SELECT extversion FROM pg_extension WHERE extname = 'sql_firewall'")" 1.1

mode learning
equals 'a learned statement: one tree' "$(made 'SELECT i FROM t WHERE i = 1' 'SELECT i FROM t WHERE i = 2')" 1
wait_saved
[ "$(tree_of 'SELECT i FROM t WHERE i = %')" -gt 0 ] 2>/dev/null &&
	ok 'it is saved' || not_ok 'it is saved' "$(tree_of 'SELECT i FROM t WHERE i = %')"
equals 'another session makes none' "$(made 'SELECT i FROM t WHERE i = 3')" 0
mode enforcing
equals 'nor in enforcing' "$(made 'SELECT i FROM t WHERE i = 4')" 0

mode learning
app -c "SELECT current_setting('work_mem'), i FROM t" >/dev/null
wait_saved
equals 'a sensitive call: an empty tree' "$(tree_of 'SELECT current_setting%')" 0
equals 'which is not made again' "$(made "SELECT current_setting('work_mem'), i FROM t")" 0

long=$(seq -s ' OR ' -f 'v ~ (i::text || %g::text)' 1 600)
app -c "SELECT v FROM t WHERE $long" >/dev/null
wait_saved
equals 'a tree too large: an empty one' "$(tree_of 'SELECT v FROM t WHERE v ~%')" 0

# refused before it had a tree
admin -c "UPDATE sql_firewall.statements SET status = 'refused', tree = NULL
	WHERE convert_from(query, 'UTF8') LIKE 'SELECT i FROM t WHERE i = %'" >/dev/null
wait_saved
app -c 'SELECT i FROM t WHERE i = 5' >/dev/null
wait_saved
[ "$(tree_of 'SELECT i FROM t WHERE i = %')" -gt 0 ] 2>/dev/null &&
	ok 'a refused statement gets one' || not_ok 'a refused statement gets one' "$(tree_of 'SELECT i FROM t WHERE i = %')"

mode enforcing
app -c 'SELECT v FROM t' >/dev/null
wait_saved
[ "$(tree_of 'SELECT v FROM t')" -gt 0 ] 2>/dev/null &&
	ok 'a blocked statement gets one' || not_ok 'a blocked statement gets one' "$(tree_of 'SELECT v FROM t')"

# a session that has used the old list has to see the new one
mode learning
printf '%s\n' "SELECT lower('a') FROM t;" \
	"\\! psql -Xqc \"ALTER SYSTEM SET sql_firewall.sensitive_functions = 'upper'\" -c 'SELECT pg_reload_conf()' >/dev/null; sleep 1" \
	'SELECT 1;' "SELECT upper('secret') FROM t;" >/tmp/reload.sql
PGOPTIONS= app -f /tmp/reload.sql >/dev/null
wait_saved
equals 'made sensitive during a session: empty' "$(tree_of 'SELECT upper%')" 0

mode disabled
equals 'disabled: none' "$(made 'SELECT v, i FROM t')" 0

if [ -d /regress ]; then
	mode learning
	admin -c 'CREATE DATABASE regression' >/dev/null
	admin -c "ALTER DATABASE regression SET sql_firewall.firewall = 'learning'" >/dev/null
	cp -r /regress /tmp/regress
	export PGOPTIONS='-c statement_timeout=20s -c lock_timeout=5s'
	(
		cd /tmp/regress || exit
		for f in $(sed -n 's/^test: //p' parallel_schedule); do
			[ -f "sql/$f.sql" ] || continue
			timeout 60 sh -c 'until pg_isready -q -d regression; do sleep 0.2; done'
			PG_ABS_SRCDIR=/tmp/regress PG_ABS_BUILDDIR=/tmp PG_LIBDIR=/tmp PG_DLSUFFIX=.so \
				timeout 120 psql -X -q -d regression -f "sql/$f.sql" >/dev/null 2>&1 || true
		done
	)
	unset PGOPTIONS
	wait_saved
	timeout 60 sh -c 'until pg_isready -q; do sleep 0.2; done'
fi

out=$(admin -c "SELECT count(*) || ' trees, ' ||
	count(*) FILTER (WHERE sha256(tree) <> digest) || ' that do not hash to their digest'
	FROM sql_firewall.statements WHERE length(tree) > 0")
case $out in
[1-9]*' trees, 0 that do not hash to their digest') ok "$out" ;;
*) not_ok 'stored trees hash to their digests' "$out" ;;
esac
equals 'no crash from the firewall' "$(grep -c 'sql_firewall.*\(TRAP\|PANIC\)' /tmp/log)" 0

pg_ctl stop -s -m fast
if [ "$failures" -ne 0 ]; then echo "$failures failed"; exit 1; fi
echo 'all passed'
