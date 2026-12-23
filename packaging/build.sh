#!/bin/sh
# Usage: packaging/build.sh deb|rpm PG_MAJOR
#
# Writes a package to dist/.  VERSION sets its version (default: default_version
# in sql_firewall.control), CCACHE_DIR keeps the compiler cache (default:
# .ccache), ENGINE picks the container engine (default: podman).
set -eu
format=$1
major=$2
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)
version=${VERSION:-$(sed -n "s/^default_version *= *'\(.*\)'/\1/p" "$root/sql_firewall.control")}
ccache_dir=${CCACHE_DIR:-$root/.ccache}
image=sql_firewall_$format:$major

case $format in
deb) target= ;;
rpm) target='--target build' ;;
*) echo "unknown package format: $format" >&2; exit 1 ;;
esac

mkdir -p "$root/dist" "$ccache_dir"
"$engine" build $target --build-arg PG_MAJOR="$major" -t "$image" \
	-f "$root/packaging/Containerfile.$format" "$root/packaging"
"$engine" run --rm -v "$root":/src:ro -v "$root/dist":/dist -v "$ccache_dir":/ccache \
	-e CCACHE_DIR=/ccache -e PG_MAJOR="$major" -e VERSION="$version" \
	"$image" sh /src/packaging/in-$format.sh
