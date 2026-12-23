#!/bin/sh
# Run by build.sh inside the build container.
set -eu
mkdir /build
cp /src/*.c /src/*.h /src/*.sql /src/*.control /src/Makefile /src/LICENSE /build
ccache -z >/dev/null
rpmbuild -bb --define "pgmajor $PG_MAJOR" \
    --define "pkgversion $(echo "$VERSION" | tr - '~')" /src/packaging/sql_firewall.spec
ccache -s
cp /root/rpmbuild/RPMS/*/*.rpm /dist
