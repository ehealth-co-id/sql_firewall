#!/bin/sh
# Usage: test/all.sh [PG_MAJOR...]   (ENGINE as for in-container.sh)
# Tests the versions in parallel; each log is kept in a new directory.
root=$(cd "$(dirname "$0")/.." && pwd)
logs=$(mktemp -d /tmp/fwtest.XXXXXX)
[ $# -gt 0 ] || set -- 15 16 17 18 19

for v in "$@"; do
	"$root/test/in-container.sh" "$v" >"$logs/$v.log" 2>&1 &
done
wait

failed=0
for v in "$@"; do
	if [ "$(tail -n 1 "$logs/$v.log")" = 'all passed' ]; then
		echo "$v: all passed"
	else
		failed=1
		echo "$v: FAILED, see $logs/$v.log"
		grep -v '^ok' "$logs/$v.log" | tail -n 20
	fi
done
exit $failed
