# libdnsp

A C library for managing DNS zones and records on Samba Active Directory
domain controllers through MS-DNSP over DCE/RPC. Supports Kerberos and NTLM
authentication.

The public C API also works with C++ and exposes no Qt or Samba types.

libdnsp manages zones, lists child nodes and edits A, AAAA, CNAME, MX, PTR,
SRV and TXT records. NS and SOA records are read-only.

## Build and test

Requirements:

- CMake 3.20+, a C11 compiler and pkg-config.
- Samba SDK 4.19+ and development packages for talloc, tevent and Kerberos.
- A compatible Samba PIDL generator with its Perl modules.

Tests also require a C++17 compiler and CTest (ALT package: `ctest`).

On ALT, install both `samba-devel` and `samba-pidl`. SDK 4.22 or newer selects
IDL that requires PIDL 4.22 or newer; CMake checks compatibility at configuration.

```sh
cmake -S . -B build -DDNSP_BUILD_TESTS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

The default tests run offline and do not modify DNS. Live tests are opt-in.

On x86_64, builds and offline tests passed with Samba SDKs 4.19.9 and 4.22.11.
A client built with SDK 4.22.11 passed Kerberos read and write tests against
Samba AD DCs 4.19.9, 4.22.11 and 4.23.13. See the
[compatibility matrices](TESTING.md#requirements-and-compatibility).

## Install and use

Install a configured build with `cmake --install build`. Choose the installation
prefix during configuration; the public header is `<libdnsp/dnsp.h>` and the
CMake target is `LibDnsp::dnsp`. See [installation and external consumers](TESTING.md#install-and-use-from-another-project)
for a user-owned prefix, `find_package` and `pkg-config` examples.

## Further reading

- [Release notes](CHANGELOG.md)
- [Build requirements and testing](TESTING.md)
- [NDR decoding fixtures and tests](tests/fixtures/ndr/README.md)
- [Samba sources and IDL generation](samba/README.md)
- [C++17 RAII and Qt 5/6 examples](examples/cpp17/README.md)
- [Developer CLI: build-tree zone and record administration](cli_tools/README.md)

License: **GPL-3.0-or-later**; see [LICENSE.md](LICENSE.md).
