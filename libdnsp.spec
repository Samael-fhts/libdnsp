Name: libdnsp
Version: 0.0.1
Release: alt1

Summary: C library for Samba AD DNS administration over MS-DNSP
License: GPL-3.0-or-later
Group: System/Libraries
Url: https://altlinux.space/samael-fhts/libdnsp
Source: %name-%version.tar

BuildRequires: cmake >= 3.20
BuildRequires: ctest gcc-c++ pkgconfig
BuildRequires: samba-devel libkrb5-devel
BuildRequires: pkgconfig(ndr) >= 6.0.0

# The private NDR ABI is not covered by Samba's public SONAMEs.
%define samba_evr %(rpm -q --qf '%%{VERSION}-%%{RELEASE}' samba-common-libs 2>/dev/null || echo unknown)
Requires: samba-common-libs = %samba_evr

%description
libdnsp provides a synchronous C API for managing DNS zones, nodes and
resource records on Samba Active Directory domain controllers over MS-DNSP.
The public headers are usable from C and C++ without Samba or Qt types.
The API and ABI are preliminary.

%package devel
Summary: Development files for libdnsp
Group: Development/C
Requires: %name = %EVR

%description devel
Headers, pkg-config metadata and CMake package configuration for developing
C and C++ applications using libdnsp.

%prep
%setup

%build
test "%samba_evr" != unknown
# Keep the installed lookup path to Samba's private NDR library.
%cmake \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_INSTALL_LIBDIR=%_lib \
    -DCMAKE_SKIP_INSTALL_RPATH:BOOL=OFF \
    -DDNSP_BUILD_TESTS=ON
%cmake_build

%install
%cmake_install
install -D -m644 samba/README.md %buildroot%_docdir/%name-%version/SAMBA.md

%check
# Only offline tests are registered with CTest; live DC tests are opt-in.
%ctest

%files
%doc LICENSE.md README.md
%doc %_docdir/%name-%version/SAMBA.md
%_libdir/libdnsp.so.0
%_libdir/libdnsp.so.0.*

%files devel
%doc TESTING.md
%_includedir/libdnsp/
%_libdir/libdnsp.so
%_libdir/pkgconfig/libdnsp.pc
%_libdir/cmake/LibDnsp/

%changelog
* Tue Dec 01 2026 Semyon Knyazev <samael@altlinux.org> 0.0.1-alt1
- Initial build for ALT Linux.
