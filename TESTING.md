# Building and testing libdnsp

[Build](#build-and-run-offline-tests) · [Requirements](#requirements-and-compatibility) ·
[Select tests](#select-tests-and-inspect-failures) · [Memory checks](#sanitizers-and-memory-checks) ·
[Mutations](#mutation-checks) · [Live tests](#live-tests-manual-opt-in) ·
[Installation](#install-and-use-from-another-project)

## Build and run offline tests

Run from the repository root with the [dependencies](#requirements-and-compatibility) installed:

```sh
cmake --preset local
cmake --build --preset local --parallel
ctest --preset local
```

The `local` preset builds Debug in `build/local`. For a manual build, pass
`-DDNSP_BUILD_TESTS=ON` at configure time. Tests are off by default.

**CTest runs offline.** It uses temporary Kerberos caches (files or `MEMORY`)
and opens no RPC connections. `TMPDIR` selects the temporary directory.
The build includes the [live test](#live-tests-manual-opt-in); CTest never runs it.

## Requirements and compatibility

On ALT p11:

```sh
apt-get install cmake make gcc gcc-c++ pkg-config samba-devel samba-pidl \
    libtalloc-devel libtevent-devel libkrb5-devel ctest
```

| Component | Requirements |
|---|---|
| Build | CMake 3.20+, C11 compiler, make or equivalent, pkg-config, pthreads |
| Samba SDK | 4.19+ with `ndr >= 3.0.1`, `ndr_nbt`, `dcerpc`, `samba-credentials`, `samba-hostconfig`, `samba-util`, `tevent-util`, `samba-errors` |
| Code generation | Compatible Samba PIDL and matching Perl modules |
| Development files | talloc, tevent, MIT Kerberos |
| Tests | C++17 compiler; CTest to run the suite |

The build uses bundled IDL. It needs no downloads, domain controller (DC),
Python, Doxygen or Check. A missing `ctest` triggers a warning at configure time.

### Client SDKs: build and offline tests

| ALT environment (x86_64) | Samba SDK | Result |
|---|---|---|
| p10 hasher | `4.19.9-alt12` | Passed |
| p11 | `4.22.11-alt4` | Passed |

SDKs 4.20, 4.21 and 4.23 remain unverified, as do architectures other than
x86_64. Selecting an older IDL does not test an older SDK.

### Domain controllers: live tests

The Debug and sanitizer builds used Samba SDK `4.22.11-alt4` on ALT p11
x86_64. Each ran `dnsp_test_live` twice per DC using Kerberos: once read-only
and once with `--write`. All 12 runs passed.

| ALT branch on DC | Reported Samba DC version | Debug | Debug with ASan, UBSan and leak detection |
|---|---|---|---|
| p10 | `4.19.9-alt12` | Passed | Passed |
| p11 | `4.22.11` | Passed | Passed |
| Sisyphus | `4.23.13-alt1` | Passed | Passed |

These [live tests](#live-tests-manual-opt-in) exercise MS-DNSP over RPC,
not DNS queries on port 53. Windows DNS Server remains unverified.

### Cross-DC replication

A separate check used the Debug client and all three DCs in one domain.
After each write the client opened fresh connections to all three DCs and
waited for the expected state before continuing.

| Step | Write target | Expected state on each DC |
|---|---|---|
| Create a domain-scoped zone | Sisyphus | Zone present |
| Add an A record | Sisyphus | `192.0.2.41`, TTL 300 s |
| Update the address and TTL | p10 | `192.0.2.42`, TTL 600 s |
| Delete the record | p11 | Record absent, zone present |
| Delete the zone | Sisyphus | Zone absent |

All 15 checks passed without forcing replication. The final zone lists
matched the originals on every DC. This scenario is separate from
`dnsp_test_live --write`, which targets one DC per run.

### IDL and PIDL selection

`DNSP_IDL_VARIANT=AUTO` selects IDL from the SDK's `samba/version.h`.
The remote DC, `.pc` versions and `pidl --version` do not identify the SDK.

| Samba SDK | IDL | NDR helpers | Flag type |
|---|---|---|---|
| 4.19 | 4.19 | 4.19 | `int` |
| 4.20 | 4.19 | 4.20 | `ndr_flags_type` |
| 4.21 | 4.21 | 4.20 | `ndr_flags_type` |
| 4.22+ | 4.22 | 4.20 | `ndr_flags_type` |

**IDL 4.22 requires PIDL 4.22+** for `headerhelper`. CMake checks both IDLs
at configuration and stops on failure. See `build/local/CMakeFiles/pidl-check/output.log`.

```sh
rpm -q samba-devel samba-pidl
pkg-config --modversion ndr dcerpc samba-util talloc tevent krb5
```

For a custom SDK, set `PKG_CONFIG_PATH` and, if needed, `PKG_CONFIG_SYSROOT_DIR`.
Use matching headers and libraries, including at runtime.

To compare IDLs (`4.19`, `4.21`, `4.22`), use separate build directories.
`PIDL_EXECUTABLE` overrides `PATH`; the SDK still selects the NDR helpers.

```sh
cmake -S . -B build/idl419 -DDNSP_BUILD_TESTS=ON \
    -DDNSP_IDL_VARIANT=4.19 -DPIDL_EXECUTABLE=/path/to/matching/pidl
cmake --build build/idl419 --parallel
ctest --test-dir build/idl419 --output-on-failure
```

See [Samba sources and generation](samba/README.md) for generated files and signatures.

## Select tests and inspect failures

```sh
ctest --preset local -N                            # List tests
ctest --preset local -L unit                       # Filter by label
ctest --preset local -R '^dnsp\.compare\.'         # Filter by name
ctest --preset local -R '^dnsp\.rpc\.write_timeout$' -V
```

Each test runs in a separate process. Assertions remain active with `NDEBUG`.
All tests carry the `local` label.

| Name or prefix | Other labels | Coverage |
|---|---|---|
| `dnsp.consumer.c`, `dnsp.record.*` | `consumer` | C11 and C++17, deep copies, self-assignment, TXT and all readable record types |
| `dnsp.compare.*` | `consumer` | Names, zone information and properties, ordered address lists, nodes and record metadata |
| `dnsp.auth.*` | `auth` | Missing, empty, expired and not-yet-valid Kerberos caches |
| `dnsp.client.*` | `auth`, `unit` | NTLM, Samba configuration isolation and Kerberos errors |
| `dnsp.error.*` | `unit` | Status mapping, concurrent diagnostics, message bounds and compound results |
| `dnsp.internal.*` | `unit` | Simulated RPC replies, node counts, zone properties, metadata, lifetimes and allocation failures |
| `dnsp.ndr.*` | `ndr`, `unit` | [Fixed Samba NDR vectors](tests/fixtures/ndr/README.md), malformed inputs and unsupported types |
| `dnsp.rpc.*` | `rpc`, `unit` | tevent completion, timeouts, transport failures and server refusals |
| `dnsp.consumer.installed` | `installed`, `consumer` | Private installation and external C/C++ builds with `find_package(LibDnsp)` |

Rebuild consumers of the former `dnsp_node_info` layout. Test `record_count`
and `child_count` against zero instead of using `has_records` and `has_children`.
The CLI retains its 0/1 columns.

## Sanitizers and memory checks

The `asan` preset enables AddressSanitizer, UndefinedBehaviorSanitizer and
leak detection with GCC or Clang. It uses the installed Samba libraries as built.

```sh
cmake --preset asan
cmake --build --preset asan --parallel
ctest --preset asan
```

Run Valgrind on the **non-ASan** build. Definite, indirect and possible
leaks count as errors (exit code 99):

```sh
check_leaks() {
    valgrind --leak-check=full --show-leak-kinds=all \
        --errors-for-leak-kinds=definite,indirect,possible --error-exitcode=99 "$@"
}
check_leaks build/local/tests/dnsp_test_internal allocation_failures
check_leaks build/local/tests/dnsp_tevent_baseline
check_leaks build/local/tests/dnsp_test_ndr array_children tests/fixtures/ndr/array_children.bin
```

Known `possibly lost` reports remain unsuppressed and **fail strict checks**:

| Environment | Observation |
|---|---|
| tevent 0.16.2 | 512 bytes in four blocks from `tevent_register_backend`, reproducible [without libdnsp](tests/tevent_baseline.c) |
| Samba 4.22.11-alt4, `array_children` | 999 bytes in six blocks through `get_iconv_handle()` / `smb_iconv_handle_reinit()`; no definite or indirect losses |

## Mutation checks

```sh
python3 tests/mutate.py --output build/mutations.json
```

The script runs a baseline, then injects eight defects individually in a
temporary tree. Only the expected assertion failure counts as detection.
It accepts `PIDL_EXECUTABLE` and `DNSP_IDL_VARIANT` as environment variables.

## Live tests: manual opt-in

Use a **dedicated Samba AD test DC** and a **separate Kerberos cache**.
Never use the application or default cache. Use the DC's registered hostname:
an alias with the same IP may lack a Kerberos service principal.

This read-only run checks zone properties and repeated connections. The
subshell removes its private cache on exit, including on failure:

```sh
(
    set -e
    file=$(mktemp "${XDG_RUNTIME_DIR:?}/dnsp-live.XXXXXXXX")
    cache="FILE:$file"
    trap 'kdestroy -c "$cache"' EXIT
    kinit -c "$cache" user@EXAMPLE.ORG
    build/local/tests/dnsp_test_live dc.example.org "$cache"
)
```

**Write only to zones created by this run.** Append an option to the
`dnsp_test_live` command above to enable writes:

| Option | Coverage |
|---|---|
| `--write MX` | CRUD for one type: `A`, `AAAA`, `CNAME`, `MX`, `PTR`, `SRV` or `TXT` |
| `--write` | All seven types, tree navigation, renames, IPv4/IPv6 PTRs and snapshot lifetimes |

**Skip the full run if any reverse zone overlaps `198.18.0.0/16`.**
Automatic PTR selection can pick an existing, more specific zone.

Cleanup may reconnect and deletes only confirmed test zones. A timed-out
write may have succeeded. Inspect the zones after a crash, failed cleanup or
unknown outcome. In replicated domains, allow time for deletions to propagate.

## Install and use from another project

Set the prefix at **configure time**. `cmake --install --prefix` alone does
not update `libdnsp.pc`. This private install uses a relative `lib` directory:

```sh
prefix="$PWD/build/prefix"
cmake -S . -B build/install -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib
cmake --build build/install --parallel
cmake --install build/install
```

Consumers include `<libdnsp/dnsp.h>`. Samba, Kerberos, talloc and tevent are
runtime dependencies. See the [C++17 and Qt examples](examples/cpp17/README.md).

### CMake

```cmake
find_package(LibDnsp CONFIG REQUIRED)
target_link_libraries(example PRIVATE LibDnsp::dnsp)
```

Build the external C11 and C++17 consumers against the private install:

```sh
cmake -S tests/consumer -B build/external -DCMAKE_PREFIX_PATH="$prefix"
cmake --build build/external --parallel
ctest --test-dir build/external --output-on-failure
```

### pkg-config

`dnsp.consumer.installed` covers CMake. Check `pkg-config` and RPM installation separately.

```sh
export PKG_CONFIG_PATH="$prefix/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
cc tests/local.c -o build/consumer-c $(pkg-config --cflags --libs libdnsp) \
    -Wl,-rpath,"$prefix/lib"
./build/consumer-c
```

System installs normally need no extra runtime path. The ALT RPM uses the
distribution's library directory. Absolute custom library/include directories
and relocatable `.pc` files remain unverified.

## Automation

Use `local` and `asan` for repeatable offline runs. Record SDK versions and
CTest logs. Keep credentials and production DC access out of CI. The repository
includes no CI workflow.
