#!/bin/sh
# Usage: docs/prototype/policy/run.sh PG_MAJOR
# Needs the sql_firewall_test image, which test/in-container.sh builds.
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
${ENGINE:-podman} run --rm -v "$dir":/p:ro sql_firewall_test:"$1" sh -c '
    mkdir /b && cp /p/Makefile /p/fwpolicy.c /b &&
    make -s -C /b with_llvm=no COPT=-Werror install &&
    gosu postgres sh /p/in-container.sh'
