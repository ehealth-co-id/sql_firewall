# Runs inside the test container as root; see update.sh.
set -u
export PATH="$PATH:$(pg_config --bindir)"
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected '$3', got '$2'"; fail=1; fi; }
build() { rm -rf /build; mkdir /build; cp -r $1/*.c $1/*.h $1/*.sql $1/*.control $1/Makefile /build; [ -d $1/rules ] && cp -r $1/rules /build
	make -C /build -s with_llvm=no install >/dev/null || exit 1
	[ -d /build/rules ] && make -C /build/rules -s with_llvm=no install >/dev/null; true; }
mkdir /data && chown postgres /data
pg() { gosu postgres sh -c "PATH=$PATH; pg_ctl -w -D /data -l /tmp/log $1 >/dev/null"; }
P="psql -qXAt -U postgres"
app() { psql -qXAt -U app -d postgres -c "$1" 2>&1; }
mode() { $P -c "alter role app set sql_firewall.firewall='$1'"; }
build /old
gosu postgres sh -c "PATH=$PATH; initdb -D /data -A trust --no-sync >/dev/null && echo \"shared_preload_libraries='sql_firewall'\" >>/data/postgresql.conf"
pg start
$P -c 'create extension sql_firewall' -c 'create role app login' -c 'create table t (a int, b int, c int)' -c 'grant all on t to app'
mode learning; app 'select a, b from t where a = 1' >/dev/null; sleep 3
check "1.0 learns" "$($P -c "select count(*) from sql_firewall.statements where status='approved'")" 1

echo "# new library, extension not yet updated"
pg stop; build /src; pg start; sleep 2
mode enforcing
case $(app 'select a, b from t where a = 2') in
*'Prohibited SQL statement'*) got=blocked ;; *) got=allowed ;;
esac
check "a rule of 1.0 counts no more" "$got" blocked
check "and the log says so" "$(grep -c 'ignores 1 rules made for another version' /tmp/log)" 1
mode learning; app 'select a, b from t where a = 1' >/dev/null; sleep 3
mode enforcing
check "learned again" "$(app 'select a, b from t where a = 2')" ""
check "no errors in the log" "$(grep -E 'ERROR|FATAL|PANIC' /tmp/log | grep -v 'Prohibited' | grep -vc 'due to administrator command')" 0

echo "# updated"
# a session that was open before the update stays and runs on
mode learning
tree="select coalesce((select (sha256(tree) = digest)::text from sql_firewall.statements where fingerprint_version = 3 and convert_from(query,'UTF8') like 'select a, b%'), 'no row')"
check "no tree before the update" "$($P -c "select count(*) from information_schema.columns where table_name = 'statements' and column_name = 'tree'")" 0
printf '%s\n' 'select a, b from t where a = 3;' \
	"\\! psql -qXAt -U postgres -c 'alter extension sql_firewall update'; sleep 2" \
	'select a, b from t where a = 4;' >/tmp/open.sql
check "old session runs on" "$(psql -qXAt -U app -d postgres -f /tmp/open.sql 2>&1)" ""
sleep 3
check "a rule without a tree gets it" "$($P -c "$tree")" true
check "the rules of 1.0 stay" "$($P -c "select count(*) from sql_firewall.statements where fingerprint_version = 2 and status = 'approved'")" 1
check "version" "$($P -c "select extversion from pg_extension where extname='sql_firewall'")" \
	"$(sed -n "s/^default_version *= *'\(.*\)'/\1/p" /src/sql_firewall.control)"
sleep 2; mode enforcing
check "rules still allow" "$(app 'select a, b from t where a = 5')" ""
pg restart; sleep 2
check "and after a restart" "$(app 'select a, b from t where a = 6')" ""

echo "# back to the 1.0 library"
pg stop; rm -f "$(pg_config --pkglibdir)/sql_firewall_rules.so"; build /old; pg start; sleep 2
check "1.0 library loads the rules" "$(app 'select a, b from t where a = 6')" ""
mode learning; app 'select a from t where b = 1' >/dev/null; sleep 3
check "1.0 library still saves" "$($P -c "select count(*) from sql_firewall.statements where status='approved' and convert_from(query,'UTF8') like 'select a from%'")" 1
grep -E 'ERROR|FATAL|PANIC' /tmp/log | grep -v 'Prohibited\|administrator command' | head -5
echo "failed=$fail"
exit $fail
