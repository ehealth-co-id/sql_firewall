# Runs inside the test container as postgres; see upgrade.sh.
set -eu
export PGHOST=/tmp PGDATABASE=postgres
old=/usr/lib/postgresql/$OLD/bin
new=/usr/lib/postgresql/$NEW/bin
cluster() {		# bindir datadir
	"$1/initdb" -A trust -E UTF8 --locale=C.UTF-8 --no-data-checksums -D "$2" >/dev/null 2>&1 ||
		"$1/initdb" -A trust -E UTF8 --locale=C.UTF-8 -D "$2" >/dev/null
	cat >>"$2/postgresql.conf" <<CONF
shared_preload_libraries = 'sql_firewall'
unix_socket_directories = '/tmp'
listen_addresses = ''
CONF
}
sql() { "$new/psql" -X -q -At -v ON_ERROR_STOP=1 "$@" 2>&1; }
# mode MODE: the application role.s
mode() { sql -c "ALTER ROLE app SET sql_firewall.firewall = '$1'" >/dev/null; }
as_app() { sql -U app -c "$1"; }
statements() {
	cat <<'SQL'
SELECT v FROM items WHERE id = 1
SELECT v FROM items WHERE id > 1 AND v LIKE 'a%' ORDER BY v LIMIT 3
INSERT INTO items VALUES (2, 'b') ON CONFLICT (id) DO NOTHING
UPDATE items SET v = 'c' WHERE id = 2
DELETE FROM items WHERE id = 3
SELECT v, count(*) FROM items GROUP BY v HAVING count(*) > 1
WITH q AS (SELECT id FROM items) SELECT count(*) FROM q
SHOW server_version
SQL
}

cluster "$old" /tmp/old
"$old/pg_ctl" -D /tmp/old start -s -w -l /tmp/old.log
sql -c 'CREATE EXTENSION sql_firewall' -c 'CREATE ROLE app LOGIN' \
	-c 'CREATE TABLE items (id int PRIMARY KEY, v text)' -c 'GRANT ALL ON items TO app' >/dev/null
mode learning
statements | while read -r q; do as_app "$q" >/dev/null; done
sleep 3
learned=$(sql -c "SELECT count(*) FROM sql_firewall.statements WHERE status = 'approved' AND rolename = 'app'")
"$old/pg_ctl" -D /tmp/old stop -s -m fast

cluster "$new" /tmp/new
"$old/pg_controldata" /tmp/old | grep -q 'checksum version: *0' || rm -rf /tmp/new
[ -d /tmp/new ] || { "$new/initdb" -A trust -E UTF8 --locale=C.UTF-8 -D /tmp/new >/dev/null
	printf "shared_preload_libraries = 'sql_firewall'\nunix_socket_directories = '/tmp'\nlisten_addresses = ''\n" >>/tmp/new/postgresql.conf; }
cd /tmp
"$new/pg_upgrade" -b "$old" -B "$new" -d /tmp/old -D /tmp/new -s /tmp >/tmp/upgrade.log 2>&1 ||
	{ tail -30 /tmp/upgrade.log; grep -h -B3 -A3 "ERROR" /tmp/new/pg_upgrade_output.d/*/log/*.log | head -30; exit 1; }

"$new/pg_ctl" -D /tmp/new start -s -w -l /tmp/new.log
sleep 3
failed=0
kept=$(sql -c "SELECT count(*) FROM sql_firewall.statements WHERE status = 'approved' AND rolename = 'app'")
echo "$OLD to $NEW: $learned rules learned, $kept in the table after the upgrade"
[ "$learned" = 8 ] && [ "$kept" = 8 ] || failed=1
statements >/tmp/statements
mode enforcing
while read -r q; do
	if as_app "$q" >/dev/null; then echo "allowed  $q"
	else echo "BLOCKED  $q"; failed=1; fi
done </tmp/statements
if as_app "SELECT id FROM items" >/dev/null; then echo 'unlearned statement was allowed'; failed=1; fi
"$new/pg_ctl" -D /tmp/new stop -s -m fast
[ $failed = 0 ] && echo 'upgrade: all passed' || { echo 'upgrade: FAILED'; exit 1; }
