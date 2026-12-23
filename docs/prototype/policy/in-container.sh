# Runs inside the test image as postgres.
export PGHOST=/tmp PGDATABASE=postgres PGDATA=/tmp/d
initdb -A trust >/dev/null 2>&1
pg_ctl -o "-c shared_preload_libraries=fwpolicy -k /tmp -c listen_addresses=127.0.0.1" -l /tmp/l -w start >/dev/null
q() { psql -AXqt -v ON_ERROR_STOP=1 "$@" 2>&1; }
t() { # expected(allow|policy|address|other) name psql-args
	want=$1 name=$2; shift 2
	if out=$(q "$@"); then got=allow
	else case $out in *"object policy"*) got=policy;; *"client address"*) got=address;; *) got=other;; esac; fi
	if [ $want = $got ]; then echo "ok   $name: $got"; else echo "DIFF $name: want $want, got $got: $out"; fi
}
q <<'S' || exit 1
create user app; create user boss superuser; create role worker; grant worker to app;
create table orders(id int, card text); insert into orders values (1,'x');
create table secrets(id int); create schema hidden; create table hidden.h(id int);
create table parted(id int) partition by range(id); create table part1 partition of parted for values from (0) to (9);
create view v as select * from secrets;
create function definer() returns bigint language sql security definer as 'select count(*) from secrets';
create function inner_f(int) returns int immutable language plpgsql as 'begin return $1; end';
create function outer_f() returns int language plpgsql as 'begin return inner_f(1); end';
grant all on all tables in schema public, hidden to app, worker; grant usage on schema hidden to app;
grant execute on function pg_read_file(text) to app;
security label for sql_firewall on table secrets is 'secret';
security label for sql_firewall on table parted is 'secret';
security label for sql_firewall on schema hidden is 'secret';
security label for sql_firewall on column orders.card is 'secret';
security label for sql_firewall on function inner_f(int) is 'secret';
security label for sql_firewall on function pg_read_file(text) is 'files';
security label for sql_firewall on role app is 'deny=secret,files';
security label for sql_firewall on role boss is 'deny=secret';
S
t allow  'untagged column' -U app -c 'select id from orders'
t policy 'tagged column' -U app -c 'select card from orders'
t policy 'whole row' -U app -c 'select o from orders o'
t policy 'tagged column in WHERE' -U app -c "select id from orders where card='x'"
t allow  'count(*)' -U app -c 'select count(*) from orders'
t policy 'update tagged column' -U app -c "update orders set card='y'"
t policy 'table' -U app -c 'select * from secrets'
t policy 'through a view' -U app -c 'select * from v'
t policy 'through SECURITY DEFINER' -U app -c 'select definer()'
t policy 'schema' -U app -c 'select * from hidden.h'
t policy 'partition named directly' -U app -c 'select * from part1'
t policy 'COPY table' -U app -c 'copy secrets to stdout'
t policy 'EXPLAIN only' -U app -c 'explain select * from secrets'
t policy 'TRUNCATE' -U app -c 'truncate secrets'
t policy 'superuser with label, select' -U boss -c 'select * from secrets'
t policy 'superuser with label, DROP' -U boss -c 'drop table hidden.h'
t policy 'pg_read_file' -U app -c "select pg_read_file('PG_VERSION')"
t policy 'function folded while planning' -U app -c 'select inner_f(1)'
t policy 'function called by a function' -U app -c 'select outer_f()'
t policy 'after SET ROLE' -U app -c 'set role worker' -c 'select * from secrets'
t allow  'unlabelled superuser' -c 'select * from secrets'
t other  'app relabels itself' -U app -c "security label for sql_firewall on role app is null"
printf '%s\n' "set plan_cache_mode=force_generic_plan; prepare p as select id from orders; execute p;" \
	"\\! psql -Xqc \"security label for sql_firewall on table orders is 'secret'\"" "execute p;" > /tmp/c.sql
t policy 'cached plan, label added later' -U app -f /tmp/c.sql
echo hi > /tmp/f; q -U app -c '\lo_import /tmp/f' >/dev/null
q -c "security label for sql_firewall on function lo_open(oid, int) is 'files'"
t policy 'fast-path function call' -U app -c '\lo_import /tmp/f'
q -c 'alter table secrets rename to renamed'
t policy 'renamed table' -U app -c 'select * from renamed'
t allow  'KNOWN GAP: ALTER TABLE by superuser with label' -U boss -c 'alter table renamed add x int'
q -c "security label for sql_firewall on role app is 'from=127.0.0.0/8'"
t allow   'allowed address' -h 127.0.0.1 -U app -c 'select 1'
t address 'socket not listed' -U app -c 'select 1'
t allow   'KNOWN GAP: utility from socket' -U app -c 'show work_mem'
q -c "security label for sql_firewall on role app is 'from=local,10.0.0.0/8'"
t allow   'socket listed' -U app -c 'select 1'
t address 'address not listed' -h 127.0.0.1 -U app -c 'select 1'
echo "-- labels in pg_dumpall:"; pg_dumpall | grep -i 'security label'
grep -i 'panic\|terminated by' /tmp/l || true
