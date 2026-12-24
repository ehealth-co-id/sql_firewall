#!/bin/sh
# Usage: test/xver.sh [PG_MAJOR...]   (ENGINE as for in-container.sh)
# Do the statements in xver.sql get the same digest on every version?  Each is
# compared with the last version given.  Not in xver.sql, because PostgreSQL
# builds them differently: views (15 against 16 and later) and MERGE (15 and
# 16 against 17 and later).
set -eu
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)
[ $# -gt 0 ] || set -- 15 16 17 18 19
for ref; do :; done

out=$(mktemp -d /tmp/fwxver.XXXXXX)
for v; do
	"$engine" build -q --build-arg PG_MAJOR="$v" -t sql_firewall_test:"$v" \
		-f "$root/test/Containerfile" "$root/test" >/dev/null
	"$engine" run --rm --network=none -v "$root":/src:ro sql_firewall_test:"$v" sh -c '
		mkdir /build && cp -r /src/*.c /src/*.h /src/*.sql /src/*.control /src/Makefile /src/rules /build &&
		make -C /build -s with_llvm=no install >/dev/null &&
		gosu postgres sh /src/test/xver-run.sh' >"$out/$v" 2>"$out/$v.err" &
done
wait

failed=0
for v; do
	[ -s "$out/$v" ] || { echo "$v: failed, see $out/$v.err"; exit 2; }
done
for v; do
	[ "$v" != "$ref" ] || continue
	differ=$(awk -F'\t' 'NR==FNR { d[$2] = $1; next } d[$2] != $1 { print "  " $2 }' \
		"$out/$ref" "$out/$v")
	if [ -n "$differ" ]; then
		failed=1
		printf '%s: differs from %s:\n%s\n' "$v" "$ref" "$differ"
	else
		echo "$v: same as $ref ($(wc -l <"$out/$v") statements)"
	fi
done
exit $failed
