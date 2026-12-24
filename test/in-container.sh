#!/bin/sh
# Usage: test/in-container.sh PG_MAJOR   (ENGINE=docker, or ENGINE with the path of wslc.exe)
set -eu
major=$1
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)
context=$root/test
case $engine in
*wslc*)	# a Windows program: give it Windows paths
	root=$(wslpath -w "$root")
	context=$(wslpath -w "$context") ;;
esac
(cd "$(dirname "$0")" && "$engine" build --build-arg PG_MAJOR="$major" \
    -t sql_firewall_test:"$major" -f "$context/Containerfile" "$context" >/dev/null 2>&1) ||
    { echo "building the image for PostgreSQL $major failed" >&2; exit 1; }
"$engine" run --rm -v "$root":/src:ro sql_firewall_test:"$major" sh -c '
    mkdir /build && cp -r /src/*.c /src/*.h /src/*.sql /src/*.control /src/Makefile /src/rules /build &&
    perl /src/test/check_fields.pl /src/fingerprint_fields.txt "$(pg_config --includedir-server)" &&
    make -C /build -s with_llvm=no COPT="-Werror" install &&
    gcc -Wall -Werror -I/build -I"$(pg_config --includedir-server)" -o /tmp/decide_test /src/test/decide_test.c /build/decide.o &&
    /tmp/decide_test &&
    gosu postgres sh /src/test/run.sh'
