#!/bin/sh
# Usage: test/upgrade.sh [OLD NEW]   (major versions; ENGINE as for in-container.sh)
#
# Do rules learned on one major version still hold after pg_upgrade to another?
set -eu
old=${1:-15}
new=${2:-18}
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)

"$engine" build -q --build-arg PG_MAJOR="$new" -t sql_firewall_test:"$new" \
	-f "$root/test/Containerfile" "$root/test" >/dev/null
printf 'FROM sql_firewall_test:%s\nRUN apt-get update -q && apt-get install -y -q --no-install-recommends postgresql-%s postgresql-server-dev-%s\n' \
	"$new" "$old" "$old" |
	"$engine" build -q -t sql_firewall_upgrade:"$old-$new" -f - "$root/test" >/dev/null

"$engine" run --rm -v "$root":/src:ro -e OLD="$old" -e NEW="$new" \
	sql_firewall_upgrade:"$old-$new" sh -c '
	set -e
	for v in $OLD $NEW; do
		mkdir /build$v && cp -r /src/*.c /src/*.h /src/*.sql /src/*.control /src/Makefile /src/rules /build$v
		make -C /build$v -s with_llvm=no PG_CONFIG=/usr/lib/postgresql/$v/bin/pg_config install >/dev/null
	done
	gosu postgres sh /src/test/upgrade-run.sh'
