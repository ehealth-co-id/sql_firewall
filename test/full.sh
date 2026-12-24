#!/bin/sh
# Usage: test/full.sh   (ENGINE as for in-container.sh)
#
# Everything to run before a release, all at once: the tests on each version,
# the digest comparison, pg_upgrade, the update from a release, the packages and the assertion build.
# Benchmarks are left out, as they need an idle machine.
set -u
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root" || exit 1
logs=$(mktemp -d /tmp/fwfull.XXXXXX)

# several stages use these, so build them before the stages would, all at once
for v in 15 16 17 18 19; do
	"$engine" build -q --build-arg PG_MAJOR=$v -t sql_firewall_test:$v \
		-f test/Containerfile test >"$logs/image-$v.log" 2>&1 &
done
wait

stages=
# stage NAME COMMAND
stage() {
	name=$1; shift
	stages="$stages $name"
	{
		start=$(date +%s)
		sh -c "$*" >"$logs/$name.log" 2>&1
		echo "$? $(($(date +%s) - start))" >"$logs/$name.status"
	} &
}
stage versions test/all.sh
stage module test/swap.sh
stage digests test/xver.sh
stage upgrade test/upgrade.sh 15 18
stage update 'test/update.sh ${OLD:-v1.0.0}'
stage trees test/trees.sh
stage cassert 'test/cassert.sh && PARTS=swap IMAGE=sql_firewall_cassert:18.4 test/swap.sh 18'
stage deb 'packaging/build.sh deb 15 && packaging/test.sh deb 15'
stage rpm 'packaging/build.sh rpm 19 && packaging/test.sh rpm 19'
wait

failed=0
for name in $stages; do
	read -r status seconds <"$logs/$name.status"
	if [ "$status" = 0 ]; then
		echo "$name: passed in ${seconds}s"
	else
		failed=1
		echo "$name: FAILED after ${seconds}s, see $logs/$name.log"
		grep -v '^ok' "$logs/$name.log" | tail -n 20
	fi
done
exit $failed
