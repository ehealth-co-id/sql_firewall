# Built by in-rpm.sh, which defines pgmajor, pkgversion and rulesabi.
%global debug_package %{nil}
%global pgdir /usr/pgsql-%{pgmajor}

Name:     sql_firewall_%{pgmajor}
Version:  %{pkgversion}
Release:  1%{?dist}
Summary:  SQL firewall for PostgreSQL %{pgmajor}
License:  PostgreSQL
URL:      https://github.com/ehealth-co-id/sql_firewall
Requires: postgresql%{pgmajor}-server
# the interface has to agree, not the version
Requires: %{name}-rules-abi = %{rulesabi}

%description
Blocks SQL a role has not run before.  Add sql_firewall to
shared_preload_libraries and restart the server to load it.

%package rules
Summary:  Rules of the SQL firewall for PostgreSQL %{pgmajor}
Requires: postgresql%{pgmajor}-server
Provides: %{name}-rules-abi = %{rulesabi}

%description rules
Risk checks and generalizers.  New connections use an updated version; the
server need not be restarted.

%build
make -C /build %{?_smp_mflags} PG_CONFIG=%{pgdir}/bin/pg_config CC="ccache gcc" with_llvm=no BUILD=%{pkgversion}

%install
make -C /build PG_CONFIG=%{pgdir}/bin/pg_config CC="ccache gcc" with_llvm=no BUILD=%{pkgversion} install DESTDIR=%{buildroot}
install -D -m 644 /build/LICENSE %{buildroot}%{_licensedir}/%{name}/LICENSE

%preun
if [ "$1" = 0 ]; then
	echo "Remove sql_firewall from shared_preload_libraries before the next restart, or the server will not start." >&2
fi

%files
%license %{_licensedir}/%{name}/LICENSE
%{pgdir}/lib/sql_firewall.so
%{pgdir}/share/extension/sql_firewall.control
%{pgdir}/share/extension/sql_firewall--*.sql

%files rules
%license %{_licensedir}/%{name}/LICENSE
%{pgdir}/lib/sql_firewall_rules.so
