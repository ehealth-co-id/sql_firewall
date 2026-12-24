#!/bin/sh
# Usage: test/profile.sh [PG_MAJOR]   (podman; OUT, MODE, LEARN, PROTOCOL, CLIENTS, SCRIPT)
#
# CPU profile of the server's backends running pgbench -S, or SCRIPT, a pgbench
# script in test/ such as profile-join.sql.  For MODE it writes
# OUT/MODE.perf, which https://www.speedscope.app opens, and OUT/MODE.txt, the
# share of samples in each function.  Only user space is sampled: time asleep,
# waiting for a lock for example, does not show.
set -eu
major=${1:-15}
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)
out=${OUT:-$(mktemp -d /tmp/fwprof.XXXXXX)}
mkdir -p "$out"
chmod 777 "$out"

(cd "$root/test" && "$engine" build -q --build-arg PG_MAJOR="$major" \
	-t sql_firewall_test:"$major" -f Containerfile . >/dev/null)
printf 'FROM sql_firewall_test:%s\nRUN apt-get update -q && apt-get install -y -q linux-perf\n' "$major" |
	"$engine" build -q -t sql_firewall_perf:"$major" -f - "$root/test" >/dev/null

# perf_event_open is outside the default seccomp profile
"$engine" run --rm --security-opt seccomp=unconfined --shm-size=1g \
	-v "$root":/src:ro -v "$out":/out \
	-e MODE="${MODE:-permissive}" -e LEARN="${LEARN:-0}" \
	-e PROTOCOL="${PROTOCOL:-prepared}" -e CLIENTS="${CLIENTS:-8}" \
	-e SCRIPT="${SCRIPT:-}" \
	sql_firewall_perf:"$major" sh -c '
	mkdir /build && cp -r /src/*.c /src/*.h /src/*.sql /src/*.control /src/Makefile /src/rules /build &&
	make -C /build -s with_llvm=no install >/dev/null &&
	gosu postgres sh /src/test/profile-run.sh'
echo "profile in $out"
