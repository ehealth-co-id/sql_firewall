#!/bin/sh
# Usage: test/bench.sh [PG_MAJOR]   (ENGINE=docker, or ENGINE with the path of wslc.exe)
#
# Cost of the firewall on pgbench -S, as enforcing/disabled throughput in
# back-to-back pairs.  MODE=permissive LEARN=0 measures statements without rules.  One statement repeated by every client is the worst case
# for the shared lock and call counter.
# CLIENTS, PAIRS, SECONDS_PER_RUN and SCALE change the load.
set -eu
major=${1:-18}
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)
context=$root/test
case $engine in
*wslc*)	# a Windows program: give it Windows paths
	root=$(wslpath -w "$root")
	context=$(wslpath -w "$context") ;;
esac
(cd "$(dirname "$0")" && "$engine" build --build-arg PG_MAJOR="$major" \
    -t sql_firewall_test:"$major" -f "$context/Containerfile" "$context" >/dev/null 2>&1) ||
    { echo "building the image for PostgreSQL $major failed" >&2; exit 1; }
"$engine" run --rm --shm-size=8g -v "$root":/src:ro \
    -e CLIENTS="${CLIENTS:-1 $(nproc) $(($(nproc) * 2))}" \
    -e PAIRS="${PAIRS:-15}" -e SECONDS_PER_RUN="${SECONDS_PER_RUN:-5}" \
    -e SCALE="${SCALE:-50}" -e MODE="${MODE:-enforcing}" -e LEARN="${LEARN:-1}" sql_firewall_test:"$major" sh -c '
    mkdir /build && cp -r /src/*.c /src/*.h /src/*.sql /src/*.control /src/Makefile /src/rules /build &&
    make -C /build -s with_llvm=no install >/dev/null &&
    gosu postgres sh /src/test/bench-run.sh'
