#!/bin/sh
# Usage: test/trees.sh [PG_MAJOR...]   (ENGINE as for in-container.sh)
#
# statements.tree: which statements get one, that it is made once, and that each
# hashes to its statement's digest.  With REGRESS set to the src/test/regress of
# a PostgreSQL source tree, also for the statements of its regression SQL.
set -u
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)
[ $# -gt 0 ] || set -- 15 19
regress=
[ -z "${REGRESS:-}" ] || regress="-v $REGRESS:/regress:ro"

logs=$(mktemp -d /tmp/fwtrees.XXXXXX)
for v; do
	"$engine" build -q --build-arg PG_MAJOR="$v" -t sql_firewall_test:"$v" \
		-f "$root/test/Containerfile" "$root/test" >/dev/null
	# shellcheck disable=SC2086
	"$engine" run --rm --network=none -v "$root":/src:ro $regress sql_firewall_test:"$v" sh -c '
		mkdir /build && cp -r /src/*.c /src/*.h /src/*.sql /src/*.control /src/Makefile /src/rules /build &&
		make -C /build -s with_llvm=no COPT=-Werror install >/dev/null &&
		exec gosu postgres sh /src/test/trees-run.sh' >"$logs/$v.log" 2>&1 &
done
wait

failed=0
for v; do
	case $(tail -n 1 "$logs/$v.log") in
	'all passed') echo "$v: all passed"; grep ' trees, ' "$logs/$v.log" ;;
	*) failed=1; echo "$v: FAILED, see $logs/$v.log"; grep -v '^ok' "$logs/$v.log" | tail -n 30 ;;
	esac
done
exit $failed
