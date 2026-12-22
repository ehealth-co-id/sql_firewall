#!/bin/sh
# Usage: test/fuzz.sh [SECONDS]   (ENGINE as for in-container.sh)
# Fuzzes the rule set parser in format.c.
set -eu
seconds=${1:-60}
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)
"$engine" build -q --build-arg PG_MAJOR=18 -t sql_firewall_test:18 \
	-f "$root/test/Containerfile" "$root/test" >/dev/null
"$engine" run --rm -v "$root":/src:ro -e SECONDS_TO_RUN="$seconds" sql_firewall_test:18 sh -c '
	apt-get update -qq >/dev/null && apt-get install -y -qq clang libclang-rt-dev >/dev/null 2>&1 &&
	mkdir /tmp/fuzz /tmp/fuzz/corpus && cd /tmp/fuzz &&
	clang -w -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
		-I"$(pg_config --includedir-server)" -I/src -D_GNU_SOURCE \
		/src/test/fuzz/format_fuzz.c /src/format.c \
		"$(find /usr/lib -name libpgport.a | head -n 1)" -o fuzz || exit 1
	# a seed with one rule, so that mutations start from something valid
	perl -e "sub u{pack q(N),shift} sub str{u(length \$_[0]).\$_[0]}
		print u(0x46575253),u(1),u(1),u(18),u(1),str(q(db)),str(q(role)),u(0),chr(7)x32,u(6),str(q(SELECT ?)),u(0)" >corpus/seed &&
	./fuzz -max_total_time="$SECONDS_TO_RUN" -max_len=4096 -print_final_stats=1 corpus 2>&1 | tail -n 20'
