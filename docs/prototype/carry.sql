create table t(id int, v text); insert into t select g,g from generate_series(1,200000) g; analyze t;
create function fa(i int) returns bigint language sql volatile begin atomic insert into t values(i,'a'); select count(*) from t where id=i; end;
create function pl(i int) returns text language plpgsql as $$declare r text; begin select v into r from t where id=i; return r; end$$;
create materialized view mv as select 1 x;
prepare early(int) as select v from t where id=$1;
set plan_cache_mode=force_generic_plan;
execute early(1);
set fwproto.reset=off; set fwproto.active=on;
\echo == cached while off, no reset
execute early(1);
set fwproto.active=off; set fwproto.reset=on; set fwproto.active=on;
\echo == after reset
execute early(1);
\echo == generic plan reused
execute early(2);
\echo == unrelated DDL then reuse
create function zz() returns int language sql as 'select 1';
execute early(3);
\echo == plpgsql twice
select pl(1); select pl(2);
\echo == BEGIN ATOMIC
select fa(1);
\echo == CTAS / REFRESH / cursor / COPY
create table c1 as select 1 x;
refresh materialized view mv;
begin; declare c cursor for select 1; fetch c; commit;
copy (select 1) to stdout;
\echo == parallel
set parallel_setup_cost=0; set parallel_tuple_cost=0; set min_parallel_table_scan_size=0;
set debug_parallel_query=on;
explain (analyze, costs off, timing off, summary off, buffers off) select count(*) from t where id<100;
