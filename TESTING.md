# Building and testing libdnsp

## Requirements and compatibility

The build generates C sources from bundled IDL in `<build>/generated/`.
It downloads nothing and leaves the source tree unchanged. A domain controller
(DC), Doxygen, Python and the Check framework are not needed for a normal build.

| Component | Requirements |
|---|---|
| Build tools | CMake 3.20+, a C11 compiler, a build tool such as make, pkg-config |
| Samba SDK | Samba 4.19+, `ndr >= 3.0.1`, `ndr_nbt`, `dcerpc`, `samba-credentials`, `samba-hostconfig`, `samba-util`, `samba-errors`, `tevent-util` |
| Code generation | Samba PIDL with its Perl modules; IDL 4.22 needs PIDL 4.22+ (`headerhelper` support) |
| Other build dependencies | talloc, tevent and MIT Kerberos development files; pthreads support |
| Tests | Also a C++17 compiler and the `ctest` executable |
| Runtime | Compatible libraries for the dependencies above; no compilers or CTest needed |

Build packages for the tested ALT p11 environment:

```sh
apt-get install cmake make gcc gcc-c++ pkg-config samba-devel samba-pidl \
    libtalloc-devel libtevent-devel libkrb5-devel ctest
```

Run with package-management privileges and configured repositories. CMake does
not install packages. Package names may differ on other distributions.

To inspect dependency versions:

```sh
pkg-config --modversion ndr dcerpc samba-util talloc tevent krb5
```

Build and offline checks have passed on x86_64 with Samba **4.19.9-alt12**
in a p10 hasher and **4.22.11-alt4** on p11. Live checks used SDK 4.22.11-alt4.
Do not mix SDK headers and libraries from different builds.

Real SDK 4.20–4.21 builds, Samba 4.23, other architectures and Windows DNS Server
remain unverified. Older IDL/PIDL checks on SDK 4.22 do not validate older SDKs.
Having ADMC installed on a system does not prove it can also run libdnsp.

For a custom SDK, set `PKG_CONFIG_PATH` / `PKG_CONFIG_SYSROOT_DIR` and the matching
library paths. Its runtime libraries must remain available to the loader.

### IDL and PIDL selection

By default, `DNSP_IDL_VARIANT=AUTO` reads the SDK's `samba/version.h`: SDK 4.19–4.20
selects IDL 4.19, SDK 4.21 selects IDL 4.21, and SDK 4.22+ selects IDL 4.22.
The remote DC, `.pc` versions and `pidl --version` do not identify the build SDK.

Hand-written NDR helpers are selected independently: SDK 4.19 uses helpers 4.19
with `int` flags, while SDK 4.20+ uses helpers 4.20 with `ndr_flags_type`.
An IDL override never changes the helper selection. The library and NDR tests
use the same selected sources and headers; generated signatures are not rewritten.

CMake finds `pidl` in `PATH`. To select another installed generator:

```sh
cmake -S . -B build -DPIDL_EXECUTABLE=/path/to/matching/pidl
```

CMake checks generation of both selected IDLs on every configuration, separately
from compilation. An incompatible PIDL or broken Perl modules stop configuration;
there is no fallback to older IDL. See `<build>/CMakeFiles/pidl-check/output.log`.

On ALT, check both packages with `rpm -q samba-devel samba-pidl`. The RPM minimums
of 4.19 do not guarantee a compatible pair: SDK 4.22 with PIDL 4.21, for example,
cannot generate the automatically selected IDL.

To compare snapshots on one SDK:

```sh
cmake -S . -B build-idl419 -DDNSP_BUILD_TESTS=ON \
    -DDNSP_IDL_VARIANT=4.19 -DPIDL_EXECUTABLE=/path/to/pidl419
cmake -S . -B build-idl421 -DDNSP_BUILD_TESTS=ON \
    -DDNSP_IDL_VARIANT=4.21 -DPIDL_EXECUTABLE=/path/to/old/pidl
cmake -S . -B build-idl422 -DDNSP_BUILD_TESTS=ON \
    -DDNSP_IDL_VARIANT=4.22 -DPIDL_EXECUTABLE=/path/to/new/pidl
```

Use the same build commands and existing tests for each variant, with consistent
SDK headers and libraries within each build. Generation, local adapters and
remaining internal Samba dependencies are described in [samba/README.md](samba/README.md).

## Build and run offline tests

```sh
cmake -S . -B build -DDNSP_BUILD_TESTS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Tests are off by default. `DNSP_BUILD_TESTS=ON` builds offline tests and the manual
live-test executable. If CTest is missing, configuration warns but still allows
test programs to build; on ALT, install the separate `ctest` package.

The equivalent preset uses `build/local` instead of `build`:

```sh
cmake --preset local
cmake --build --preset local --parallel
ctest --preset local
```

All CTest scenarios run offline, without real RPC sockets or user Kerberos caches.
Auth tests use their own temporary file or MEMORY caches. Set `TMPDIR` to choose
the temporary directory.

Client-preparation cases stop before transport access. They check stored NTLM
values, isolation and cleanup of loadparm configuration, and Kerberos errors at
context creation, cache iteration/finalization and Samba import. Allocation,
access, I/O, unsupported-backend and expired-ticket codes keep distinct library
categories and their original KRB5 code. Missing/empty/future/corrupt caches still
report authentication failure; no user's cache is modified or destroyed.

## Select tests and inspect failures

```sh
ctest --test-dir build -N
ctest --test-dir build -R '^dnsp\.record\.' --output-on-failure
ctest --test-dir build -R '^dnsp\.rpc\.write_timeout$' -V
ctest --test-dir build -L unit --output-on-failure
```

CTest runs each named scenario in a separate process. Each scenario checks one
related contract; its assertions remain active with `NDEBUG`.

| Test prefix / label | Coverage |
|---|---|
| `dnsp.record.*`, `consumer` | C API used from C++: copying, self-assignment, TXT and all readable record types |
| `dnsp.consumer.c` | A separate C11 consumer of the public API |
| `dnsp.auth.*`, `auth` | Missing, empty, expired and not-yet-valid Kerberos caches |
| `dnsp.error.*` | Status classification, message bounds and operation-step reports |
| `dnsp.internal.*`, `unit` | Names, conversions, malformed replies, result ownership, allocation failures and compound operations with local RPC substitutes |
| `dnsp.ndr.*`, `ndr` | Fixed Samba-generated binary record/array buffers, real NDR decoding, conversion, result ownership, truncated inputs and trailing data |
| `dnsp.rpc.*`, `rpc` | Real tevent waiting and completion; read/write timeouts, send/timer/event-loop failures and server rejection |
| `dnsp.consumer.installed`, `installed` | Install to a private prefix, then build and run C/C++ consumers through `find_package(LibDnsp)` |

The installed-consumer test writes only to `<build>/consumer-prefix` and
`<build>/consumer-build`, not system directories. It does not validate RPM
dependencies or installation on a clean OS.

Node views expose `record_count` and `child_count` instead of the former
`has_records` and `has_children` fields. Rebuild consumers and replace presence
tests with `count != 0` (not `count == 1`). `dnsp.internal.node_counts` covers
leaves, empty nodes and branch-count refinement, including counts above one;
`node_count_failure` checks cleanup when that existing follow-up query fails.
The developer CLI's `nodes` output intentionally keeps its 0/1 presence columns.

`dnsp_zone_get_info()` remains unchanged. Additional read-only zone settings
are exposed through `dnsp_zone_get_properties()` from the same `ZoneInfo` RPC.
The `zone_*properties`, `zone_property_policies`, `zone_address_families` and
`zone_allocation_failures` internal cases check all additional fields, normalized
policies, IPv4/IPv6 lists, empty/absent data, malformed arrays, ownership after
client close and cleanup at every allocation boundary. The frozen NDR vectors
still cover records/record arrays, not full zone-property RPC responses.

`dnsp_record_get_metadata()` returns a separate borrowed view of the raw flags
and timestamp. The `available` predicate distinguishes server observations
(including a zero/static timestamp) from local values with no server metadata.
Internal `record_metadata*` cases cover local copies, successful/failed set,
allocation failures and server writes that neither replay metadata nor refresh
snapshots. NDR cases also verify metadata after freeing the decoded input;
`dnsp.ndr.record_metadata` derives a nonzero timestamp and unknown flag bits
in memory from the fixed A vector. The RPC header serial remains ignored.

Mocked transport tests check libdnsp's handling of fixed replies and failures.
The NDR group additionally decodes committed structure buffers generated by
installed Samba, without Python or a DC during the test run. See
[NDR fixtures, test flow and maintenance](tests/fixtures/ndr/README.md).

Neither group checks real authentication, complete network RPC exchanges or DC
behavior. Use live tests for those checks.

## Install and use from another project

Choose the prefix when configuring. For example, these commands install only
under your home directory and require no system package changes:

```sh
cmake -S . -B build/install -DCMAKE_INSTALL_PREFIX="$HOME/.local/opt/libdnsp" -DCMAKE_INSTALL_LIBDIR=lib
cmake --build build/install --parallel
cmake --install build/install
```

The explicit relative `lib` directory makes this example independent of the
distribution's `lib`/`lib64` default. The RPM uses the normal ALT library directory.
Runtime Samba, Kerberos, talloc and tevent dependencies must remain installed.

A separate CMake consumer needs no Samba headers in its source code:

```cmake
cmake_minimum_required(VERSION 3.20)
project(example LANGUAGES C)
find_package(LibDnsp CONFIG REQUIRED)
add_executable(example main.c)
target_link_libraries(example PRIVATE LibDnsp::dnsp)
```

Put this file and your `main.c` in `consumer/`, then configure and build it:

```sh
cmake -S consumer -B consumer/build -DCMAKE_PREFIX_PATH="$HOME/.local/opt/libdnsp"
cmake --build consumer/build --parallel
```

For `pkg-config`, with the same configured prefix and `lib` layout:

```sh
export PKG_CONFIG_PATH="$HOME/.local/opt/libdnsp/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
cc main.c -o example $(pkg-config --cflags --libs libdnsp) -Wl,-rpath,"$(pkg-config --variable=libdir libdnsp)"
```

The runtime path is useful for this non-system prefix. Normal system-installed
libraries do not need that extra path. Do not change only the install-time prefix
and expect `libdnsp.pc` to follow it: reconfigure with the intended prefix first.
Custom absolute library/include directories and relocatable `.pc` installation
remain outside the currently verified packaging layout.

The [C++17 and Qt examples](examples/cpp17/README.md) show ownership and worker-thread
use. Installed public headers and external consumers are also checked by
`dnsp.consumer.installed`; that test uses CMake, not `pkg-config` or RPM installation.

## Sanitizers and memory checks

```sh
cmake --preset asan
cmake --build --preset asan --parallel
ctest --preset asan
```

This GCC/Clang preset enables AddressSanitizer, UndefinedBehaviorSanitizer and
leak detection without suppressions. System Samba libraries are not rebuilt
with instrumentation.

Run Valgrind on a normal build, not an ASan build:

```sh
valgrind --leak-check=full --show-leak-kinds=all \
    --errors-for-leak-kinds=definite,indirect,possible --error-exitcode=99 \
    build/tests/dnsp_test_internal allocation_failures
```

With tevent 0.16.2, Valgrind may report four `possibly lost` blocks totaling
512 bytes from `tevent_register_backend`. To reproduce without libdnsp:

```sh
valgrind --leak-check=full --show-leak-kinds=all \
    build/tests/dnsp_tevent_baseline
```

Source: [tests/tevent_baseline.c](tests/tevent_baseline.c). These diagnostics are
not suppressed. Counting possible leaks as errors gives a nonzero exit status;
this is not a clean strict Valgrind pass and does not excuse other diagnostics.

The new NDR path also initializes Samba's charset/iconv machinery. With Samba
4.22.11-alt4, a strict Valgrind run of `dnsp_test_ndr array_children` reported
999 bytes in six `possibly lost` blocks, with allocation stacks through
`get_iconv_handle()` / `smb_iconv_handle_reinit()`, and no definite or indirect
losses. This diagnostic is not suppressed or counted as a clean pass:

```sh
valgrind --leak-check=full --show-leak-kinds=all \
    --errors-for-leak-kinds=definite,indirect,possible --error-exitcode=99 \
    build/tests/dnsp_test_ndr array_children "$PWD/tests/fixtures/ndr/array_children.bin"
```

## Mutation checks

```sh
python3 tests/mutate.py --output build/mutations.json
```

Requires Python 3, CMake, CTest and the normal build dependencies. The script
checks a baseline, then inserts eight known defects one at a time in disposable
source copies and runs the matching tests. It never changes the working tree
or contacts a DC. `PIDL_EXECUTABLE` and `DNSP_IDL_VARIANT` can be set in its environment.

Only the expected assertion failure counts as detection, not a compilation
error, timeout or unrelated crash. This checks selected contracts, not an
exhaustive mutation score.

## Live tests: manual opt-in

Use a dedicated Samba AD test DC and a separate, pre-created Kerberos cache,
never the application's or default cache. CTest never runs this program.

Read-only:

```sh
build/tests/dnsp_test_live dc.example.org FILE:/path/to/test-ccache
```

Full end-to-end write test:

```sh
build/tests/dnsp_test_live dc.example.org FILE:/path/to/test-ccache --write
```

CRUD for one record type:

```sh
build/tests/dnsp_test_live dc.example.org FILE:/path/to/test-ccache --write MX
```

Supported types: `A`, `AAAA`, `CNAME`, `MX`, `PTR`, `SRV`, `TXT`. A single-type run
still creates a test zone, performs common preliminary checks and removes the zone.

**Write only to zones created by this run.** Before the full write test, check
for existing reverse zones overlapping `198.18.*`. Automatic PTR selection could
otherwise target an existing, more specific zone.

The test skips existing reverse-zone candidates and deletes only zones whose
creation it confirmed. It does not destroy the credential cache or change
network, routing or Samba settings. Afterwards, destroy only your temporary test cache.

Cleanup after an error is best-effort and may reconnect. Failed cleanup, an
unknown write outcome or a crash requires manual inspection of the reported zone
names. Never assume that a timed-out write had no effect.

Recheck changes to the live test on the dedicated test DC. Passing offline tests
does not establish that network CRUD works.

## Automation

Use the `local` and `asan` presets for consistent developer and CI runs. Record
SDK versions and CTest logs when testing in a clean environment.

No CI-specific workflow is included. Agree on runners, package repositories and
the live-test environment separately; keep secrets and production DC access out
of ordinary builds.
