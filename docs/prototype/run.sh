#!/bin/sh
# Usage: docs/prototype/run.sh PG_MAJOR
# Needs the sql_firewall_test image, which test/in-container.sh builds.
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
engine=${ENGINE:-podman}
image=sql_firewall_test:$1
echo "### carrying a fingerprint on the plan"
$engine run --rm -v "$dir":/p:ro "$image" sh -c '
    mkdir /b && cp /p/Makefile /p/fwproto.c /b &&
    make -s -C /b with_llvm=no COPT=-Werror install &&
    gosu postgres sh -c "
        initdb -D /tmp/d >/dev/null 2>&1
        pg_ctl -D /tmp/d -o \"-c compute_query_id=on -c shared_preload_libraries=fwproto -k /tmp\" -l /tmp/l -w start >/dev/null
        psql -h /tmp -AXqt -f /p/carry.sql 2>&1"'
echo "### statements sharing a core query ID"
$engine run --rm -v "$dir":/p:ro "$image" gosu postgres sh /p/queryid-gaps.sh 2>/dev/null
