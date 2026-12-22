#!/bin/sh
# Usage: test/in-container.sh PG_MAJOR   (ENGINE=docker to use Docker)
set -eu
major=$1
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)
$engine build -q --build-arg PG_MAJOR="$major" -t sql_firewall_test:"$major" \
    -f "$root/test/Containerfile" "$root/test" >/dev/null
$engine run --rm -v "$root":/src:ro sql_firewall_test:"$major" sh -c '
    mkdir /build && cp /src/*.c /src/*.h /src/*.sql /src/*.control /src/Makefile /build &&
    perl /src/test/check_fields.pl /src/fingerprint_fields.txt "$(pg_config --includedir-server)" &&
    make -C /build -s with_llvm=no COPT="-Werror -DFW_TEST_STALL" install &&
    gosu postgres sh /src/test/run.sh'
