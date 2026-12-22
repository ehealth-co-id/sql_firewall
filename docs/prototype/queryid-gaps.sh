initdb -D /tmp/d >/dev/null; pg_ctl -D /tmp/d -o "-c compute_query_id=on -k /tmp" -l /tmp/l -w start >/dev/null
q(){ psql -h /tmp -XqAt -c "explain (verbose, costs off) $1" | grep -i "query id" | sed "s|\$|   $1|"; }
psql -h /tmp -Xqc "create table t(id int, v text); create sequence a; create sequence b"
q "select nextval('a')"; q "select nextval('b')"
q "select pg_read_file('x')"; q "select pg_read_file('/etc/passwd')"
q "select v from t where id in (1,2)"; q "select v from t where id in (1,2,3)"
q "select v from t where id=1 and v='x'"; q "select v from t where v='x' and id=1"
q "select v from t where id=1"; q "select v from t z where id=1"
q "select v from t limit 1"; q "select v from t limit 1000000"
