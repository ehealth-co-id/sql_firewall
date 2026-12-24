#!/bin/sh
# Usage: test/try.sh FILE.sql [PG_MAJOR]
#
# Which statements does sql_firewall learn and then not recognise?  Runs the
# file in learning mode, then again on a fresh database in enforcing mode, and
# lists what had no rule the second time.  Takes about 15 seconds.
set -eu
file=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
major=${2:-18}
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d /tmp/fwtry.XXXXXX)
chmod 755 "$work"
cp "$file" "$work/try.sql"
chmod 644 "$work/try.sql"

"$engine" build -q --build-arg PG_MAJOR="$major" -t sql_firewall_test:"$major" \
	-f "$root/test/Containerfile" "$root/test" >/dev/null
"$engine" run --rm --network=none -v "$root":/src:ro -v "$work":/try:ro sql_firewall_test:"$major" sh -c '
	mkdir /build && cp -r /src/*.c /src/*.h /src/*.sql /src/*.control /src/Makefile /src/rules /build &&
	make -C /build -s with_llvm=no install >/dev/null && gosu postgres sh /src/test/try-run.sh'
