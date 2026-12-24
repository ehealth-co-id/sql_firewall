#!/bin/sh
# Usage: test/update.sh [OLD] [PG_MAJOR...]   (ENGINE as for in-container.sh)
#
# From the release OLD (a git ref or a directory, default v1.0.0) to the working tree and back:
# the new library before ALTER EXTENSION UPDATE, the update, and the old library
# on the updated tables.
set -eu
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)
old=${1:-v1.0.0}
[ $# -gt 0 ] && shift
[ $# -gt 0 ] || set -- 15 19

work=$(mktemp -d /tmp/fwupdate.XXXXXX)
chmod 755 "$work"
if [ -d "$old" ]; then
	cp -r "$old/." "$work"
else
	git -C "$root" archive "$old" | tar x -C "$work"
fi

failed=0
for v in "$@"; do
	"$engine" build -q --build-arg PG_MAJOR="$v" -t sql_firewall_test:"$v" \
		-f "$root/test/Containerfile" "$root/test" >/dev/null
	echo "== PostgreSQL $v"
	"$engine" run --rm -v "$root":/src:ro -v "$work":/old:ro sql_firewall_test:"$v" \
		sh /src/test/update-run.sh >"$work.$v.log" 2>&1 || failed=1
	grep -E '^(ok|FAIL|#|failed)' "$work.$v.log" || tail -n 20 "$work.$v.log"
done
rm -rf "$work"
exit $failed
