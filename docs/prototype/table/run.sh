#!/bin/sh
# Usage: docs/prototype/table/run.sh PG_MAJOR
# Needs the sql_firewall_test image, which test/in-container.sh builds.
set -eu
root=$(cd "$(dirname "$0")/../../.." && pwd)
${ENGINE:-podman} run --rm -v "$root":/src:ro sql_firewall_test:"$1" sh -c '
    mkdir /b /fw && cp /src/docs/prototype/table/* /b &&
    cp /src/*.c /src/*.h /src/*.sql /src/*.control /src/Makefile /fw &&
    make -s -C /b with_llvm=no COPT=-Werror install >/dev/null &&
    make -s -C /fw with_llvm=no install >/dev/null &&
    gosu postgres sh /src/docs/prototype/table/in-container.sh'
