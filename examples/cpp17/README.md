# libdnsp examples: C++17 and Qt 5/6

Start with [local_records.cpp](local_records.cpp). It runs offline and uses
the **installed C library**. The examples need no Samba headers. The C++ and
Qt wrappers are examples, not part of the installed API.

| Task | C++17 | Qt 5/6 |
|---|---|---|
| Offline | [Compare zones and records, copy and move values](local_records.cpp) | [Compare nodes and preserve TXT bytes](qt_local_records.cpp) |
| Read from a DC | [List zones, children and records with metadata](read_dns.cpp) | [Pass snapshots from a worker to the UI](qt_read_dns.cpp) |
| Write to a test DC | [Create a zone, edit records and delete the zone](write_dns.cpp) | — |

Shared headers: [RAII wrappers](dnsp_raii.hpp), [Qt value adapters](qt_values.hpp)
and [output for all nine readable record types](record_output.hpp).

## Build and run offline

Requirements: CMake 3.20+, a C++17 compiler and an installed libdnsp.
From the repository root, install the [local build](../../TESTING.md#build-and-run-offline-tests)
into a private prefix. With `libdnsp-devel` installed, skip `cmake --install`
and omit `CMAKE_PREFIX_PATH`.

```sh
cmake --install build/local --prefix "$PWD/build/cpp17-prefix"
cmake -S examples/cpp17 -B build/cpp17 \
    -DCMAKE_PREFIX_PATH="$PWD/build/cpp17-prefix" \
    -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON
cmake --build build/cpp17 --parallel
ctest --test-dir build/cpp17 --output-on-failure
./build/cpp17/dnsp_cpp17_local_records
```

`BUILD_TESTING=ON` enables the offline snapshot lifetime and metadata test.
For Qt, install the QtCore and QtConcurrent development packages and append
one of these pairs to the `cmake -S` command:

| Build | Additional options |
|---|---|
| Qt 6 | `-DDNSP_EXAMPLES_BUILD_QT=ON -DDNSP_EXAMPLES_QT_MAJOR=6` |
| Qt 5 | `-DDNSP_EXAMPLES_BUILD_QT=ON -DDNSP_EXAMPLES_QT_MAJOR=5` |

Either Qt build includes the plain C++ programs. Run `./build/cpp17/dnsp_qt_local_records`
offline. Use separate build directories to keep both Qt versions.

## Read from a server

Use the domain controller's registered DNS name for Kerberos. An alias can
resolve to the same IP address but lack a service principal. Each shell block
creates a private cache under `XDG_RUNTIME_DIR` and destroys it on exit,
including on failure.

```sh
(
    set -e
    file=$(mktemp "${XDG_RUNTIME_DIR:?}/dnsp-read.XXXXXXXX")
    cache="FILE:$file"
    trap 'kdestroy -c "$cache"' EXIT
    kinit -c "$cache" user@EXAMPLE.ORG
    ./build/cpp17/dnsp_cpp17_read_dns dc.example.org "$cache" example.org @
)
```

For Qt, substitute `dnsp_qt_read_dns`. The last two arguments are the zone
and owner: `@` for the apex, `www` or `www.example.org.` for a child.

- `list_nodes()` returns immediate children. Names are relative to the zone.
- `list_records()` returns records at the owner only. A missing owner is an
  error; a filter with no matches returns an empty list. `DNSP_TYPE_ALL`
  fails if a record cannot be decoded or converted.

## Write to a test server

**This example creates and deletes a zone.** It requires `--write`, a new
name below `.invalid` and permission to create and delete zones. Use a
dedicated test DC. The initial name check cannot prevent concurrent creation.

```sh
(
    set -e
    file=$(mktemp "${XDG_RUNTIME_DIR:?}/dnsp-write.XXXXXXXX")
    cache="FILE:$file"
    trap 'kdestroy -c "$cache"' EXIT
    kinit -c "$cache" user@EXAMPLE.ORG
    ./build/cpp17/dnsp_cpp17_write_dns dc.example.org "$cache" \
        "cpp17-demo-$(date +%s)-$$.invalid" --write
)
```

The program deletes the zone only after all steps succeed. On failure it
prints the zone name. Inspect that zone before retrying: some writes may
have succeeded. Releasing local resources does not roll back DNS changes.

## Matching names and comparing snapshots

Two observations can refer to the same zone but show different settings.
For example, [local_records.cpp](local_records.cpp) changes `is_paused`:

```cpp
if (dnsp_name_equal(before.name, after.name) && !dnsp_zone_info_equal(&before, &after)) {
    std::cout << "Same zone name, different zone information\n";
}
```

| Function | What must match |
|---|---|
| `dnsp_name_equal()` | DNS names ignoring ASCII case and the optional final dot. No expansion of relative names or `@`. |
| `dnsp_zone_info_equal()` | All basic fields, including the optional directory DN. |
| `dnsp_zone_properties_equal()` | All extended properties, including server status and the order and numeric values of IP addresses. |
| `dnsp_node_info_equal()` | Name and both counts. Matching counts do not guarantee identical records or descendants. |
| `dnsp_record_view_equal()` | Type and RDATA. Pass `true` to include TTL or `false` to ignore it. |
| `dnsp_record_metadata_equal()` | Availability and, if available, timestamp and all flags. A refresh can change the timestamp alone. |

Match zones within one DC, nodes within one zone and records at one owner.
A zone summary may differ from a detailed query: it omits the directory DN
and derives the update policy from enumeration flags.

## Ownership and lifetimes

The RAII wrappers release their resources on destruction. `Client` is neither
copyable nor movable. Open, use and close it in one thread, without overlapping
calls. Records and result wrappers support moves; `Record::clone()` makes a
deep copy.

| Accessor | Result | Lifetime |
|---|---|---|
| `Zone::info()`, `ZoneList::at()`, `NodeList::at()` | Owned strings and scalar fields | Independent of the zone or list |
| `Zone::properties()` | Copy including address lists and optional file name | Independent of the zone |
| `Zone::properties_view()` | Borrowed properties from the same RPC as `info()` | Until the zone is freed |
| `RecordList::at()` | Editable record copy | Independent of the list |
| `RecordList::snapshot_at()` | Editable copy plus original server metadata | Independent of the list and client |
| `Record::view()` | Borrowed value; unavailable on temporaries | Until destruction or a successful `set()` |
| `Record::native_handle()` | Borrowed C handle | Owned by the record; never free it separately |

```cpp
auto saved = [&] {
    dnsp_example::Client client(server, ccache);
    auto records = client.list_records("example.org", "www", DNSP_TYPE_A);
    return records.snapshot_at(0); // Throws Error for an empty list.
}();

std::cout << "TTL: " << saved.value.view().ttl_seconds << '\n';
if (saved.metadata.available) {
    std::cout << "Rank: " << (saved.metadata.flags & DNSP_RECORD_RANK_MASK) << '\n';
}
```

For available metadata, a zero timestamp means a static record. Other values
count UTC hours since 1601-01-01. Editing `saved.value` leaves `saved.metadata`
intact. The editable copy itself has no server metadata.

## Local edits and server writes

```cpp
auto address = dnsp_example::Record::a("192.0.2.10", 300);
client.add_record("example.org", "host", address);

auto changed = address.view();
changed.ttl_seconds = 600;
address.set(changed); // Local copy only.
client.update_ttl("example.org", "host", address, 600); // RPC.
```

A record stores type, TTL in seconds (including zero) and RDATA. Zone and
owner are separate arguments. Targets such as `mail` are absolute (`mail.`).
NS and SOA are read-only. Read again after a write to get a fresh snapshot.

## Errors and compound operations

Most failures throw `dnsp_example::Error`. `what()` gives a message;
`detail()` retains the code, source and native diagnostics.

`create_zone()`, `rename_record()` and `create_address_ptr()` return a report
and set `dnsp_error`. Check each step even when the overall operation fails:

```cpp
dnsp_error error{};
const auto result = client.rename_record("example.org", "old", "new", address, error);
if (error.code != DNSP_OK) {
    // Inspect result.add_new and result.delete_old before retrying.
}
```

`client.create_address_ptr("example.org", "host", address, error)` reports
`address` and `ptr` separately. Both zones must exist. The most specific
reverse zone wins unless an explicit zone is passed as the last argument.
If the PTR fails, the address may remain. For `OUTCOME_UNKNOWN`, read back
the affected data before deciding whether to retry.

## Qt threading and values

[qt_read_dns.cpp](qt_read_dns.cpp) copies inputs into `QtConcurrent::run`.
The worker owns the client, lists and records. Only independent Qt values
reach `QFutureWatcher::finished` on the main thread. The example waits for
the worker before exiting: `QFuture::cancel()` does not cancel DNS RPCs.

```cpp
auto record = dnsp_example::qt::address_record(QStringLiteral("192.0.2.10"), 300);
auto text = dnsp_example::qt::txt_record({QByteArray("one"), QByteArray("two")});
```

- `QByteArray` preserves TXT bytes, including non-UTF-8 data and empty parts.
  Embedded NULs are rejected.
- `dnsp_example::qt::utf8()` converts strings for `Record` factories. DNS
  names require ASCII or IDNA A-labels. Use `QUrl::toAce` for internationalized
  names and handle `@` and service labels separately.
