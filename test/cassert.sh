#!/bin/sh
# Usage: test/cassert.sh [PG_VERSION]   (ENGINE as for in-container.sh)
#
# Runs the tests on a server with assertions, AddressSanitizer and UBSan, which
# the release packages of the other tests don't have.  The first run builds
# PostgreSQL.
set -eu
version=${1:-18.4}
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)
"$engine" build -q --build-arg PG_VERSION="$version" -t sql_firewall_cassert:"$version" \
	-f "$root/test/Containerfile.cassert" "$root/test" >/dev/null
"$engine" run --rm -v "$root":/src:ro sql_firewall_cassert:"$version" sh -c '
	mkdir /build /tmp/reports && chmod 777 /tmp/reports &&
	cp /src/*.c /src/*.h /src/*.sql /src/*.control /src/Makefile /build &&
	make -C /build -s with_llvm=no COPT="-Werror -DFW_TEST_STALL" install >/dev/null || exit 1
	export ASAN_OPTIONS=detect_leaks=0:detect_stack_use_after_return=0:abort_on_error=1:log_path=/tmp/reports/asan
	export UBSAN_OPTIONS=print_stacktrace=1:log_path=/tmp/reports/ubsan
	rc=0; gosu postgres sh /src/test/run.sh || rc=1
	# assertion failures and crashes, and reports that involve this extension
	# (the tests themselves kill servers with signal 9)
	if grep -h "TRAP:\|was terminated by signal [^9]" /tmp/*.log | head -n 5 | grep .; then rc=1; fi
	grep -l "sql_firewall\|/build/" /tmp/reports/* 2>/dev/null | head -n 3 | xargs -r head -n 30
	grep -q "sql_firewall\|/build/" /tmp/reports/* 2>/dev/null && rc=1
	echo "sanitizer report files: $(ls /tmp/reports | wc -l)"
	[ $rc = 0 ] && echo "cassert: all passed" || { echo "cassert: FAILED"; exit 1; }'
