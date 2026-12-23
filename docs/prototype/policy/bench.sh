#!/bin/sh
# Usage: docs/prototype/policy/bench.sh PG_MAJOR   (about 40 seconds)
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
${ENGINE:-podman} run --rm -v "$dir":/p:ro sql_firewall_test:"$1" sh -c '
    mkdir /b && cp /p/Makefile /p/fwpolicy.c /b && make -s -C /b with_llvm=no install &&
    gosu postgres sh -c "
    export PGHOST=/tmp PGDATABASE=postgres PGDATA=/tmp/d
    initdb -A trust >/dev/null 2>&1
    pg_ctl -o \"-c shared_preload_libraries=fwpolicy -k /tmp\" -l /tmp/l -w start >/dev/null
    pgbench -i -s 5 -q >/dev/null 2>&1
    psql -Xq -v ON_ERROR_STOP=1 -f /p/bench.sql || exit 1
    for proto in simple prepared; do for i in 1 2 3; do for on in off on; do
      printf \"\$proto policy=\$on \"
      PGOPTIONS=\"-c fwpolicy.enabled=\$on\" pgbench -n -S -M \$proto -T 3 | grep ^tps
    done; done; done"'
