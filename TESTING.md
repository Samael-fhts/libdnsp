# Building and testing libdnsp

## Build and run offline tests

Run from the repository root after installing the [dependencies](#requirements-and-compatibility):

```sh
cmake -S . -B build -DDNSP_BUILD_TESTS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

**CTest runs offline.** It opens no RPC connections and uses temporary Kerberos
caches (file or `MEMORY`). `TMPDIR` selects the temporary directory.

Tests are off by default. `DNSP_BUILD_TESTS=ON` builds both the offline suite
and the [manual live test](#live-tests-manual-opt-in). A missing `ctest`
triggers a CMake warning but does not prevent compilation.

The `local` preset builds in `build/local` instead of `build`:

```sh
cmake --preset local
cmake --build --preset local --parallel
ctest --preset local
```

## Requirements and compatibility

ALT p11 packages for the library and tests:

```sh
apt-get install cmake make gcc gcc-c++ pkg-config samba-devel samba-pidl \
    libtalloc-devel libtevent-devel libkrb5-devel ctest
```

| Component | Requirements |
|---|---|
| Build | CMake 3.20+, C11 compiler, make or equivalent, pkg-config, pthreads |
| Samba SDK | 4.19+ with `ndr >= 3.0.1`, `ndr_nbt`, `dcerpc`, `samba-credentials`, `samba-hostconfig`, `samba-util`, `samba-errors`, `tevent-util` |
| Code generation | Compatible Samba PIDL and matching Perl modules |
| Development files | talloc, tevent, MIT Kerberos |
| Tests | C++17 compiler and CTest |

The build generates C sources from bundled IDL under `<build>/generated/`.
It requires no downloads, domain controller (DC), Python, Doxygen or Check.

**Verified on x86_64:** build and offline tests with Samba SDK `4.19.9-alt12`
(p10 hasher) and `4.22.11-alt4` (p11). Live tests used the p11 SDK.

**Unverified:** SDKs 4.20–4.21 and 4.23, other architectures and Windows DNS
Server. Selecting an older IDL does not test an older SDK.

### IDL and PIDL selection

With `DNSP_IDL_VARIANT=AUTO`, CMake reads the build SDK's `samba/version.h`.
The DC version, `.pc` versions and `pidl --version` do not identify that SDK.

| Samba SDK | IDL | NDR helpers | Flag type |
|---|---|---|---|
| 4.19 | 4.19 | 4.19 | `int` |
| 4.20 | 4.19 | 4.20 | `ndr_flags_type` |
| 4.21 | 4.21 | 4.20 | `ndr_flags_type` |
| 4.22+ | 4.22 | 4.20 | `ndr_flags_type` |

**IDL 4.22 requires PIDL 4.22+** for `headerhelper`. CMake finds `pidl` in
`PATH` and tests generation of both IDLs on every configuration. Failure stops
configuration without fallback. Diagnostics: `<build>/CMakeFiles/pidl-check/output.log`.

```sh
rpm -q samba-devel samba-pidl  # ALT package versions
pkg-config --modversion ndr dcerpc samba-util talloc tevent krb5
```

For a custom SDK, set `PKG_CONFIG_PATH` and, if needed, `PKG_CONFIG_SYSROOT_DIR`.
Headers and libraries must come from the same build. The runtime loader must
also find those libraries.

To compare IDL snapshots on one SDK, use a separate build directory per variant
(`4.19`, `4.21`, `4.22`). `PIDL_EXECUTABLE` overrides the generator in `PATH`:

```sh
cmake -S . -B build-idl419 -DDNSP_BUILD_TESTS=ON \
    -DDNSP_IDL_VARIANT=4.19 -DPIDL_EXECUTABLE=/path/to/matching/pidl
cmake --build build-idl419 --parallel
ctest --test-dir build-idl419 --output-on-failure
```

The SDK still selects the helpers for both the library and the NDR tests.
Generated signatures are preserved. See [Samba sources and generation](samba/README.md).

## Select tests and inspect failures

```sh
ctest --test-dir build -N                                      # List tests
ctest --test-dir build -L unit --output-on-failure              # By label
ctest --test-dir build -R '^dnsp\.record\.' --output-on-failure # By name
ctest --test-dir build -R '^dnsp\.rpc\.write_timeout$' -V       # Verbose output
```

Each scenario runs in a separate process. Assertions remain active with `NDEBUG`.

| Test name or prefix | Label | Coverage |
|---|---|---|
| `dnsp.consumer.c`, `dnsp.record.*` | `consumer` | C11 and C++17 consumers, deep copies, self-assignment, TXT and all readable record types |
| `dnsp.auth.*` | `auth` | Missing, empty, expired and not-yet-valid Kerberos caches |
| `dnsp.client.*` | `auth`, `unit` | NTLM credentials, Samba configuration isolation, Kerberos error categories and native codes |
| `dnsp.error.*` | `unit` | Status mapping, message bounds, concurrent formatting and compound results |
| `dnsp.internal.*` | `unit` | Names, conversions, malformed replies, ownership, allocation failures and compound writes |
| `dnsp.ndr.*` | `ndr`, `unit` | Decoding [fixed Samba NDR vectors](tests/fixtures/ndr/README.md), truncated inputs and trailing data |
| `dnsp.rpc.*` | `rpc`, `unit` | tevent completion, timeouts, transport failures and server refusals |
| `dnsp.consumer.installed` | `installed`, `consumer` | Private CMake installation and external C/C++ builds under `<build>/consumer-prefix` and `<build>/consumer-build` |

The installed-consumer test covers `find_package(LibDnsp)`. `pkg-config` and
RPM installation require separate checks.

### Result ownership and compatibility

- **Nodes:** `dnsp_node_info` replaced `has_records` and `has_children` with
  `record_count` and `child_count`. Rebuild consumers and test `count != 0`
  for presence. `node_count*` tests cover branch queries and failures. The CLI
  retains its 0/1 columns.
- **Zones:** `dnsp_zone_get_properties()` and `dnsp_zone_get_info()` share one
  `ZoneInfo` response. Internal tests use simulated replies for policies,
  IPv4/IPv6 lists and lifetime after client close. The NDR vectors cover
  records and record arrays only.
- **Records:** `record_metadata*` tests check borrowed flags and timestamps
  across copies, edits and writes. A zero timestamp means static only when
  `available` is set. The NDR tests verify metadata after freeing the input.

## Sanitizers and memory checks

The `asan` preset enables AddressSanitizer, UndefinedBehaviorSanitizer and leak
detection with GCC or Clang. It uses the installed Samba libraries as built.

```sh
cmake --preset asan
cmake --build --preset asan --parallel
ctest --preset asan
```

Run Valgrind on a **non-ASan build**. The following checks count definite,
indirect and possible leaks as errors (exit code 99):

```sh
check_leaks() {
    valgrind --leak-check=full --show-leak-kinds=all \
        --errors-for-leak-kinds=definite,indirect,possible --error-exitcode=99 "$@"
}
check_leaks build/tests/dnsp_test_internal allocation_failures
check_leaks build/tests/dnsp_tevent_baseline
check_leaks build/tests/dnsp_test_ndr array_children tests/fixtures/ndr/array_children.bin
```

Known `possibly lost` reports remain unsuppressed and **fail strict checks**:

| Environment | Observation |
|---|---|
| tevent 0.16.2 | 512 bytes in four blocks from `tevent_register_backend`, reproducible [without libdnsp](tests/tevent_baseline.c) |
| Samba 4.22.11-alt4, `array_children` | 999 bytes in six blocks through `get_iconv_handle()` / `smb_iconv_handle_reinit()`; no definite or indirect losses |

## Mutation checks

**Current limitation:** `tests/mutate.py` omits `.gear/libdnsp.spec` from its
temporary source copy. CMake needs this file to read the project version, so
configuration fails before the baseline runs.

```sh
python3 tests/mutate.py --output build/mutations.json
```

The Python 3 script runs the baseline, then injects eight defects one at a time
in a temporary tree. Only the expected assertion failure counts as detection.
It uses the offline build dependencies and accepts `PIDL_EXECUTABLE` and
`DNSP_IDL_VARIANT` as environment variables.

## Live tests: manual opt-in

Real authentication and network RPC require a **dedicated Samba AD test DC**
and a **separate, pre-created Kerberos cache**. Never use the application or
default cache. The read-only run checks zone queries and repeated connections:

```sh
build/tests/dnsp_test_live dc.example.org FILE:/path/to/test-ccache
```

**Writes must target only zones created by this run.** Both write modes create
a test zone and run common checks. For CRUD on one type (`A`, `AAAA`, `CNAME`,
`MX`, `PTR`, `SRV` or `TXT`):

```sh
build/tests/dnsp_test_live dc.example.org FILE:/path/to/test-ccache --write MX
```

The full run covers all seven types, tree navigation, renames, IPv4/IPv6 PTRs
and snapshot lifetimes. **Check for reverse zones overlapping `198.18.0.0/16`
first.** Automatic PTR selection can target a more specific existing zone.
Skip the full run if the range is not isolated.

```sh
build/tests/dnsp_test_live dc.example.org FILE:/path/to/test-ccache --write
```

The test skips existing IPv4 reverse-zone candidates and deletes only zones
whose creation it confirmed. Cleanup is best-effort and may reconnect.

**A timed-out write may have taken effect.** Inspect the reported zones after
a crash, failed cleanup or unknown write outcome. The test leaves the cache
intact; remove only the temporary test cache after the run.

## Install and use from another project

Set the prefix at **configure time**. Changing only `cmake --install --prefix`
does not update `libdnsp.pc`. A relative `lib` directory gives the private
installation a predictable layout:

```sh
prefix="$HOME/.local/opt/libdnsp"
cmake -S . -B build/install -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib
cmake --build build/install --parallel
cmake --install build/install
```

Consumers include `<libdnsp/dnsp.h>`. Samba, Kerberos, talloc and tevent are
required at runtime. See also the [C++17 and Qt examples](examples/cpp17/README.md).

### CMake

Link an existing C or C++ target against `LibDnsp::dnsp`:

```cmake
find_package(LibDnsp CONFIG REQUIRED)
target_link_libraries(example PRIVATE LibDnsp::dnsp)
```

Build and run the [external consumers](tests/consumer/CMakeLists.txt):

```sh
cmake -S tests/consumer -B build/external -DCMAKE_PREFIX_PATH="$prefix"
cmake --build build/external --parallel
ctest --test-dir build/external --output-on-failure
```

### pkg-config

Build the same C consumer with the private library on its runtime search path:

```sh
export PKG_CONFIG_PATH="$prefix/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
cc tests/local.c -o build/consumer-c $(pkg-config --cflags --libs libdnsp) \
    -Wl,-rpath,"$(pkg-config --variable=libdir libdnsp)"
./build/consumer-c
```

System installs normally need no extra runtime path. The ALT RPM uses the
distribution's library directory. Absolute custom library/include directories
and relocatable `.pc` files remain unverified.

## Automation

The `local` and `asan` presets support repeatable offline runs. Record SDK
versions and CTest logs. Keep credentials and production DC access out of CI.
The repository includes no CI workflow.
