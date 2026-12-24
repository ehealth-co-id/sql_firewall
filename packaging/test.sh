#!/bin/sh
# Usage: packaging/test.sh deb|rpm PG_MAJOR [IMAGE]
#
# Installs the package built by build.sh where there is no compiler, and runs
# the test suite against it.  IMAGE overrides the image to install into (deb).
set -eu
format=$1
major=$2
engine=${ENGINE:-podman}
root=$(cd "$(dirname "$0")/.." && pwd)

case $format in
deb)
	image=${3:-docker.io/library/postgres:$major-bookworm}
	install="apt-get install -y --no-install-recommends /dist/postgresql-$major-sql-firewall_*.deb /dist/postgresql-$major-sql-firewall-rules_*.deb"
	bindir=/usr/lib/postgresql/$major/bin
	as_postgres='gosu postgres' ;;
rpm)
	image=sql_firewall_rpm_server:$major
	"$engine" build --target server --build-arg PG_MAJOR="$major" -t "$image" \
		-f "$root/packaging/Containerfile.rpm" "$root/packaging"
	install="rpm -i /dist/sql_firewall_$major-*.rpm"
	bindir=/usr/pgsql-$major/bin
	# Not runuser: it stays as the parent and does not reap the servers the
	# tests kill, which then look as if they were still running.
	as_postgres='env HOME=/tmp setpriv --reuid=postgres --regid=postgres --init-groups' ;;
*) echo "unknown package format: $format" >&2; exit 1 ;;
esac

"$engine" run --rm -v "$root/test":/src/test:ro -v "$root/dist":/dist:ro "$image" sh -c "
    set -e
    if command -v gcc; then echo 'the test image has a compiler' >&2; exit 1; fi
    $install
    $as_postgres env PGBIN=$bindir sh /src/test/run.sh"
