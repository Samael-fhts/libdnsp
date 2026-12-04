# libdnsp

A C library for managing DNS zones and records on Samba Active Directory
domain controllers through MS-DNSP over DCE/RPC. Supports Kerberos and NTLM
authentication.

The public C API also works with C++ and exposes no Qt or Samba types.

**Experimental:** the API and ABI are not stable. Zone management and record
CRUD are implemented; NS and SOA records can be read but not modified.

## Build and test

Requirements:

- CMake 3.20+, a C11 compiler and pkg-config.
- Samba SDK 4.19+, talloc, tevent and Kerberos development files.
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

Build and live checks have passed with SDK 4.22.11. Real SDK 4.19–4.21 builds
remain unverified; selecting an older IDL alone does not establish compatibility.

## Further reading

- [Build requirements and testing](TESTING.md)
- [Samba sources and IDL generation](samba/README.md)
- [C++17 RAII and Qt 5/6 examples](examples/cpp17/README.md)

License: **GPL-3.0-or-later**; see [LICENSE.md](LICENSE.md).
