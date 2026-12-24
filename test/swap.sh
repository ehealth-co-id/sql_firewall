#!/bin/sh
# Usage: test/swap.sh [PG_MAJOR...]   (ENGINE as for in-container.sh)
#
# The rules module: replacing it under a running server, files that can't be
# used, and what it allows; and test/run.sh once more, with the module.
# PARTS=swap or PARTS=suite does one of the two.  IMAGE runs it on another image, such as that of cassert.sh.
set -eu
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)
[ $# -gt 0 ] || set -- 15 16 17 18 19

PARTS=${PARTS:-swap suite}
logs=$(mktemp -d /tmp/fwswap.XXXXXX)

# one VERSION swap|suite
one() {
	"$engine" run --rm -e PART="$2" \
		-e ASAN_OPTIONS=detect_leaks=0:detect_stack_use_after_return=0:abort_on_error=1:log_path=/tmp/reports/asan \
		-e UBSAN_OPTIONS=print_stacktrace=1:log_path=/tmp/reports/ubsan -v "$root":/src:ro "${IMAGE:-sql_firewall_test:$1}" sh -c '
		set -e
		mkdir -p /build /modules /tmp/reports && chmod 777 /tmp/reports && cd /build
		cp /src/*.c /src/*.h /src/*.sql /src/*.control /src/Makefile . && cp -r /src/rules .
		make -s with_llvm=no COPT=-Werror install >/dev/null
		make -s -C rules clean
		# variant NAME SOURCE [FLAGS]
		variant() {
			name=$1 source=$2; shift 2
			cp "$source" rules/sql_firewall_rules.c
			make -s -C rules with_llvm=no BUILD="$name" COPT="-Werror $*" >/dev/null
			cp rules/sql_firewall_rules.so "/modules/$name.so"
			rm rules/*.o rules/*.so
		}
		variant report /src/rules/sql_firewall_rules.c
		variant allow /src/rules/sql_firewall_rules.c -DFW_KEYS_REPORT_ONLY=false
		variant limit /src/test/rules_test.c
		variant abi /src/test/rules_test.c -DFW_TEST_ABI=99
		variant renamed /src/test/rules_test.c "-DFW_TEST_CHECK=\\\"other\\\""
		variant many /src/test/rules_test.c -DFW_TEST_MANY
		head -c 20000 /modules/allow.so >/modules/short.so
		echo "not a library, but long enough to be looked at as if it were one" >/modules/text.so
		cp "$(pg_config --pkglibdir)/pgcrypto.so" /modules/other.so 2>/dev/null ||
			cp "$(pg_config --pkglibdir)/plpgsql.so" /modules/other.so
		chown postgres "$(pg_config --pkglibdir)" && chmod -R a+rX /modules
		if [ "$PART" = swap ]; then exec gosu postgres sh /src/test/swap-run.sh; fi
		cp /modules/allow.so "$(pg_config --pkglibdir)/sql_firewall_rules.so"
		exec gosu postgres sh /src/test/run.sh'
}

for v in "$@"; do
	(
		[ -n "${IMAGE:-}" ] || "$engine" build -q --build-arg PG_MAJOR="$v" -t sql_firewall_test:"$v" \
			-f "$root/test/Containerfile" "$root/test" >/dev/null
		for part in $PARTS; do
			one "$v" "$part" >"$logs/$v-$part.log" 2>&1 &
		done
		wait
	) &
done
wait

failed=0
for v in "$@"; do
	for part in $PARTS; do
		log=$logs/$v-$part.log
		case $(tail -n 1 "$log") in
		*'all passed') echo "$v $part: all passed" ;;
		*) failed=1; echo "$v $part: FAILED, see $log"; grep -v '^ok' "$log" | tail -n 40 ;;
		esac
	done
done
exit $failed
