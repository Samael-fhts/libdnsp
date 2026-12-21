# libdnsp examples: C++17 and Qt 5/6

These examples use the **installed C library**, just like an external application.
They need no Samba headers or libdnsp sources, and the public API has no Qt types.
`dnsp_raii.hpp` is an example wrapper, not an installed or stable C++ API.

## Where to start

| File | Demonstrates | Server access |
|---|---|---|
| `local_records.cpp` | Zone and record comparisons, all seven writable record types, deep copies, moves and exceptions | None |
| `read_dns.cpp` | Zone properties, child nodes and record snapshots with server metadata | Read-only |
| `write_dns.cpp` | Create a zone; add, read, update, rename and delete records; delete the zone | Requires `--write`; new `*.invalid` zone only |
| `qt_local_records.cpp` | Comparing node summaries, copying Qt values and preserving exact TXT bytes | None |
| `qt_read_dns.cpp` | Zone properties and record metadata passed from QtConcurrent to the main thread | Read-only |
| `qt_values.hpp` | `QString`, `QList` and `QByteArray` adapters without borrowed pointers | None |
| `dnsp_raii.hpp` | Shared C++ resource-management wrappers | Only through explicit API use |
| `record_output.hpp` | Output for all nine readable record types, including read-only NS/SOA | None |

Start with `local_records.cpp`, then `read_dns.cpp`. Keep Qt RPC calls in a worker.

## Build without Qt

After building libdnsp, run from the repository root:

```sh
# Install into a private prefix; the system /usr is not modified.
cmake --install build/local --prefix "$PWD/build/cpp17-prefix"

cmake -S examples/cpp17 -B build/cpp17 \
    -DCMAKE_PREFIX_PATH="$PWD/build/cpp17-prefix" \
    -DCMAKE_BUILD_TYPE=Debug
cmake --build build/cpp17 --parallel

./build/cpp17/dnsp_cpp17_local_records
```

Requires CMake 3.20+ and a C++17 compiler. With `libdnsp-devel` installed, omit the
install step and `CMAKE_PREFIX_PATH`. Only building libdnsp itself needs the Samba
SDK and compatible PIDL; see [TESTING.md](../../TESTING.md). Use
`-DPIDL_EXECUTABLE=/path/to/matching/pidl` when configuring the library if needed.

## Build with Qt

The optional Qt examples require QtCore and QtConcurrent development packages.

```sh
cmake -S examples/cpp17 -B build/cpp17-qt6 \
    -DCMAKE_PREFIX_PATH="$PWD/build/cpp17-prefix" \
    -DDNSP_EXAMPLES_BUILD_QT=ON -DDNSP_EXAMPLES_QT_MAJOR=6
cmake --build build/cpp17-qt6 --parallel
```

For Qt 5, use a separate build directory and `-DDNSP_EXAMPLES_QT_MAJOR=5`.
Plain C++ examples are still built. `dnsp_qt_local_records` runs offline;
`dnsp_qt_read_dns` needs a domain controller (DC).

## Offline test

`-DBUILD_TESTING=ON` enables the snapshot lifetime and metadata test in either
build. The following commands reuse the Qt 6 configuration above:

```sh
cmake -S examples/cpp17 -B build/cpp17-qt6 -DBUILD_TESTING=ON
cmake --build build/cpp17-qt6 --parallel
ctest --test-dir build/cpp17-qt6 --output-on-failure
```

## Read from a server

Obtain a ticket in a separate test cache. Examples take its name, not a password;
they do not call `kinit` or use the default cache.

```sh
# XDG_RUNTIME_DIR must point to your private runtime directory.
CCACHE="FILE:${XDG_RUNTIME_DIR:?}/libdnsp-example-$$.ccache"
kinit -c "$CCACHE" user@EXAMPLE.ORG

./build/cpp17/dnsp_cpp17_read_dns dc.example.org "$CCACHE" example.org @
./build/cpp17-qt6/dnsp_qt_read_dns dc.example.org "$CCACHE" example.org @

# Run this even if the example fails.
kdestroy -c "$CCACHE"
```

Arguments: **DC**, **cache name**, **zone**, **owner/parent**. Use `@` for the zone
apex, `www` for a relative name, or `www.example.org.` for an absolute in-zone name.

`list_nodes()` returns immediate children; `list_records()` returns the owner's
own records. Neither is recursive. A missing owner is an error; no matching
records means an empty list. ALL does not silently skip undecodable record types.

DNS names must be ASCII/IDNA A-labels. Converting `QString` to UTF-8 **does not
perform IDNA encoding**. Convert internationalized domain names first, for example
with `QUrl::toAce`; handle the special owner `@` and service labels separately.

## Matching names and comparing snapshots

On one server, `dnsp_name_equal()` matches zones by name. Within one zone it
also matches zone-relative node names. It ignores ASCII case and the optional
final dot, without expanding relative names or resolving `@`.

For two `dnsp_zone_info` views from successive enumerations:

```cpp
if (dnsp_name_equal(before.name, after.name) && !dnsp_zone_info_equal(&before, &after)) {
    std::cout << "Same zone name, different zone information\n";
}
```

The [C++ example](local_records.cpp) uses a change to `is_paused`. Comparing
a list summary with a detailed query can also show a difference: the summary
omits the directory DN and derives the update policy from enumeration flags.
`dnsp_zone_properties_equal()` compares extended properties separately,
including server status and the order of addresses in each list.

The [Qt example](qt_local_records.cpp) compares two child summaries with
`dnsp_node_info_equal()`. A matching name and counts do not guarantee that
the records or descendants are unchanged.

At one owner, `dnsp_record_view_equal(&a, &b, false)` matches type and RDATA.
Passing `true` also checks the TTL. A refresh can change the timestamp alone;
`dnsp_record_metadata_equal()` detects that change independently of the value.

## Ownership and lifetimes

`Client` closes its connection. `Zone`, `ZoneList`, `NodeList` and `RecordList`
free their snapshots; `Record` frees its local data. Destructors never change
server DNS data or destroy a Kerberos cache.

These resource-owning classes are non-copyable. `Record` and result wrappers can
be moved; use the destination, not the moved-from object. `Client` cannot be moved:
create, use and close it in **one thread**, without overlapping calls.

- `Zone::info()`, `ZoneList::at()` and `NodeList::at()` return values with their
  own `std::string` data.
- `Zone::properties_view()` borrows the result of `dnsp_zone_get_properties()`
  from the same `ZoneInfo` response as `info()`. `Zone::properties()` copies all
  settings, including the address lists and optional zone file name. The Qt
  adapter copies the view directly into `QStringList` and `QString` values.
- `RecordList::at()` returns an independent, editable copy of the record value.
  `RecordList::snapshot_at()` also copies the metadata returned by
  `dnsp_record_get_metadata()` for the original list entry. Both operations are local.
- `Record::clone()` makes a deep copy; `std::move` only transfers ownership.
- `Record::view()` is still borrowed: its pointers remain valid until the record
  is destroyed or `set()` succeeds. Copying a view does not copy its strings.
  Calling `view()` on a temporary record is forbidden to prevent dangling pointers.
- `native_handle()` exposes a borrowed const pointer for C API use. Do not free it.

```cpp
auto saved = [&] {
    dnsp_example::Client client(server, ccache);
    auto records = client.list_records("example.org", "www", DNSP_TYPE_A);
    return records.snapshot_at(0); // Throws Error if the list is empty.
}();
// The snapshot outlives the list and client.
std::cout << "TTL: " << saved.value.view().ttl_seconds << '\n';
if (saved.metadata.available) {
    std::cout << "Rank: " << (saved.metadata.flags & DNSP_RECORD_RANK_MASK) << '\n';
}
```

When `metadata.available` is set, a zero timestamp identifies a static record;
other timestamps count UTC hours since 1601-01-01. Local edits to `value` leave
the saved metadata intact. The local record itself has `available == 0`.

## Local records versus server writes

```cpp
auto address = dnsp_example::Record::a("192.0.2.10", 300); // In memory only so far.
client.add_record("example.org", "host", address);       // Now perform an RPC write.

auto changed = address.view();
changed.ttl_seconds = 600;
address.set(changed); // Changes only the local Record, not DNS on the DC!

client.update_ttl("example.org", "host", address, 600);   // A separate server operation.
```

A `Record` stores type, TTL and RDATA, not zone or owner. TTL is in **seconds**;
zero is a value, not a default selector. RDATA names (CNAME/PTR/NS targets,
MX exchange and SRV target) are absolute: `"mail"` is not expanded to the zone.

Read again with `list_records()` after a write: existing snapshots do not refresh
themselves. NS/SOA can be read, but server edits return NOT_SUPPORTED.

## Errors and compound operations

Library errors normally throw `dnsp_example::Error`. Log `what()`; act on
`error.detail().code`. The full `source`, `native_code` and `message` are retained.
Exceptions release resources, but DNS changes are **not rolled back**.

`create_zone()`, `rename_record()` and `create_address_ptr()` return step reports
and a separate `dnsp_error`, not overall-status exceptions, to preserve partial success:

```cpp
dnsp_error error{};
const auto result = client.rename_record("example.org", "old", "new", address, error);
// Save/display result.add_new and result.delete_old first.
if (error.code != DNSP_OK) {
    // FAILED, SUCCEEDED, NOT_STARTED and OUTCOME_UNKNOWN are distinct states.
    // Decide whether to read back the DC state and offer recovery to the user.
}
```

Similarly, create an A/AAAA record together with its PTR:

```cpp
dnsp_error error{};
const auto result = client.create_address_ptr("example.org", "host", address, error);
// Handle result.address and result.ptr SEPARATELY.
// No reverse_zone was specified: select the most specific existing zone.
// To select one explicitly, pass std::optional<std::string> as the last argument.
```

Both zones must exist on the DC. PTR uses the address record's absolute owner
name and TTL. If PTR creation fails, the address may remain. Inspect the DC before
retrying OUTCOME_UNKNOWN; RAII does not make DNS operations transactional.

## Write demo: a new test zone only

Use a test DC with zone creation/deletion permissions and a fresh private cache
as above. Destroy only that cache after the run, including on failure. The program
requires `--write` before connecting and accepts only new zones below `.invalid`.

```sh
./build/cpp17/dnsp_cpp17_write_dns dc.example.org "$CCACHE" \
    "cpp17-demo-$(date +%s).invalid" --write
```

On full success, the zone is explicitly deleted. On error, there are **no retries
or automatic DNS cleanup**: inspect the printed zone name, especially after
OUTCOME_UNKNOWN. The zone and some records may remain.

The preflight check does not prevent races. Use a genuinely unique zone name
in a controlled test environment; a timestamp alone is not a uniqueness guarantee.

## Qt threading and values

`qt_read_dns.cpp` uses `QCoreApplication`; the same pattern works with Widgets:

1. Copy input `QString` values into a `QtConcurrent::run` task in the main thread.
2. Create, use and destroy `Client`, lists and records **inside the worker**.
3. Before releasing resources, copy results into independent Qt values.
   Preserve TXT as exact `QByteArray` bytes, not UTF-8 text.
4. Handle `QFutureWatcher::finished` in the main thread to update models/widgets.
   No borrowed pointers cross the thread boundary.

`qt_values.hpp` also converts Qt values to local records:

```cpp
auto record = dnsp_example::qt::address_record(QStringLiteral("192.0.2.10"), 300);
auto text = dnsp_example::qt::txt_record({QByteArray("one"), QByteArray("two")});
```

These calls make no RPC requests. For AAAA/MX/SRV/CNAME/PTR, use `Record` factories and
convert strings with `dnsp_example::qt::utf8()`; factories deep-copy their inputs.
Empty TXT parts are allowed; embedded NULs are rejected.

Manage worker/watcher lifetimes and avoid references to widgets that may be destroyed.
`QFuture::cancel()` **does not cancel DNS RPC**. Never close `Client` from another
thread, even when closing a window. This example waits for the worker before exiting.
