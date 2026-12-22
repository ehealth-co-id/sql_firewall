#!/bin/sh
# Usage: REGRESS=.../src/test/regress test/digests.sh OLD [PG_MAJOR]
#
# Did a change alter any fingerprint?  Runs PostgreSQL's regression SQL with
# the working tree, and again with fingerprint.c, normalize.c and plancarry.c
# taken from OLD (a git ref, or a directory holding them), then lists the
# statements whose digest differs.  A few minutes per version.
set -eu
old=$1
major=${2:-18}
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)
: "${REGRESS:?set REGRESS to the src/test/regress of a PostgreSQL source tree}"

work=$(mktemp -d /tmp/fwdigests.XXXXXX)
chmod 755 "$work"
for side in old new; do
	mkdir "$work/$side" "$work/$side.out"
	chmod 777 "$work/$side.out"
	cp "$root"/*.c "$root"/*.h "$root"/*.sql "$root"/*.control "$root"/Makefile "$work/$side"
done
for f in fingerprint.c normalize.c plancarry.c; do
	if [ -d "$old" ]; then cp "$old/$f" "$work/old/$f"
	else git -C "$root" show "$old:$f" >"$work/old/$f"; fi
done
cp "$root/test/digests-run.sh" "$work/run.sh"
chmod -R a+rX "$work/old" "$work/new" "$work/run.sh"

"$engine" build -q --build-arg PG_MAJOR="$major" -t sql_firewall_test:"$major" \
	-f "$root/test/Containerfile" "$root/test" >/dev/null
for side in old new; do
	"$engine" run --rm --network=none -v "$work/$side":/src:ro -v "$REGRESS":/regress:ro \
		-v "$work/run.sh":/run.sh:ro -v "$work/$side.out":/out sql_firewall_test:"$major" sh -c '
		mkdir /build && cp /src/* /build && make -C /build -s with_llvm=no install >/dev/null &&
		gosu postgres sh /run.sh' >"$work/$side.log" 2>&1 &
done
wait

for side in old new; do
	[ -s "$work/$side.out/decisions" ] || { echo "$side run failed, see $work/$side.log"; exit 2; }
	# OIDs in names and literals differ between clusters now and then
	sed 's/pg_temp_[0-9]*/pg_temp_N/g' "$work/$side.out/decisions" | sort >"$work/$side.sorted"
done
comm -3 "$work/old.sorted" "$work/new.sorted" >"$work/differences"
echo "$(wc -l <"$work/new.sorted") checks, $(wc -l <"$work/differences") differ (tab: only in the new run)"
head -n 20 "$work/differences" | cut -c1-200
echo "all of them: $work/differences"
[ ! -s "$work/differences" ]
