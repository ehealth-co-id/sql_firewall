#!/bin/sh
# Run by build.sh inside the build container.
set -eu
name=postgresql-$PG_MAJOR-sql-firewall
# "~" sorts a pre-release such as 1.0.0~rc1 before the release.
version=$(echo "$VERSION" | tr - '~')-1
arch=$(dpkg --print-architecture)
pg_config=/usr/lib/postgresql/$PG_MAJOR/bin/pg_config

mkdir /build && cd /build
cp /src/*.c /src/*.h /src/*.sql /src/*.control /src/Makefile /src/LICENSE .
ccache -z >/dev/null
make -s -j"$(nproc)" PG_CONFIG="$pg_config" CC="ccache gcc" with_llvm=no install DESTDIR=/stage
ccache -s

lib=/stage$($pg_config --pkglibdir)/sql_firewall.so
strip --strip-unneeded "$lib"
install -D -m 644 LICENSE /stage/usr/share/doc/$name/copyright

mkdir debian && touch debian/control
depends=$(dpkg-shlibdeps -O "$lib" | sed -n 's/^shlibs:Depends=//p')

mkdir /stage/DEBIAN
cat > /stage/DEBIAN/control <<CONTROL
Package: $name
Version: $version
Architecture: $arch
Maintainer: Ibrohim Kholilul Islam <ibrohimislam@users.noreply.github.com>
Depends: postgresql-$PG_MAJOR, $depends
Section: database
Priority: optional
Homepage: https://github.com/ehealth-co-id/sql_firewall
Description: SQL firewall for PostgreSQL $PG_MAJOR
 Blocks SQL a role has not run before.  Add sql_firewall to
 shared_preload_libraries and restart the server to load it.
CONTROL
cat > /stage/DEBIAN/prerm <<'PRERM'
#!/bin/sh
if [ "$1" = remove ]; then
	echo "Remove sql_firewall from shared_preload_libraries before the next restart, or the server will not start." >&2
fi
PRERM
chmod 755 /stage/DEBIAN/prerm

dpkg-deb --root-owner-group --build /stage "/dist/${name}_${version}_$arch.deb"
