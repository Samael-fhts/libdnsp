# Fixed Samba NDR fixtures

NDR (Network Data Representation) describes how RPC structures are encoded as
bytes. A test that constructs an already decoded C structure can check record
handling, but cannot tell whether the structure was decoded correctly from the
binary format. These tests cover that missing step.

This directory contains **15 fixed structure buffers produced by installed
Samba 4.22.11-alt4**, not network captures and not data produced by libdnsp.
[`generate.py`](generate.py) calls the native codecs exposed by
`samba.dcerpc.dnsserver` through `samba.ndr.ndr_pack()`. On the reference ALT
system these bindings belong to `python3-module-samba`.

The Python wrapper does not implement a second NDR encoder. It constructs Samba
objects with known values and asks Samba's compiled implementation to serialize
them. libdnsp's own library and generated sources are not loaded by the script.
All inputs are fixed example names and addresses; no DC, credentials, clock or
random values are involved.

## What is in the files

Each `.bin` contains exactly one serialized `DNS_RPC_RECORD` or
`DNS_RPC_RECORDS_ARRAY`, using the native NDR32, little-endian defaults. There is
no additional container, base64 encoding, RPC transport header or authentication
data. The empty array is intentionally a zero-byte file.

`manifest.json` records the reference version, encoding, generator SHA256, root
type, input values, size and SHA256 of each binary file. Computed lengths and
alignment bytes are supplied by Samba. The manifest is provenance information;
the C tests have their own explicit expected values and need no JSON parser.

| Files | Data exercised |
|---|---|
| `record_a.bin`, `record_aaaa.bin` | IPv4 and IPv6 records |
| `record_cname.bin`, `record_ptr.bin`, `record_ns.bin` | Names with mixed case and optional final dots |
| `record_mx.bin` | MX preference and exchanger |
| `record_srv.bin` | Priority, weight, port, target and a zero TTL |
| `record_txt.bin` | Three TXT parts, including an empty middle part |
| `record_txt_long.bin` | A 255-byte TXT part |
| `record_soa.bin` | SOA names and timers; RR TTL differs from minimum TTL |
| `array_empty.bin` | No returned nodes |
| `array_empty_node.bin` | One node with children but no records |
| `array_single.bin` | One node with one A record |
| `array_multiple_records.bin` | One node with A, AAAA and TXT records |
| `array_children.bin` | Three nodes with different name lengths and record counts |

The array and TXT fixtures exercise the SDK-selected hand-written NDR helpers
from `samba/ndr/4.19/` or `samba/ndr/4.20/` as well as PIDL-generated codecs.
The tests also derive truncated inputs and a record with trailing data in
memory; no separate malformed binaries are stored. Truncation checks cover
every strict prefix of the A-record buffer and every nonempty strict prefix
of the single-node array:
both incomplete headers and incomplete payloads must be rejected. A zero-byte
array is valid and is checked separately, not treated as malformed.

## How CTest uses them

[`tests/CMakeLists.txt`](../../CMakeLists.txt) passes a case name and the
**absolute source-tree path** to each binary as arguments to `dnsp_test_ndr`.
[`tests/ndr.c`](../../ndr.c) opens that path in binary mode, checks the read,
and passes the bytes and their length to the real NDR decoder compiled from
the same sources used by libdnsp. Files are not searched for in the working
directory or copied into the build tree.

```text
Committed .bin -> real NDR decoder -> Samba structures
              -> libdnsp conversion -> public record values -> assertions
```

The test checks decoded fields and record conversion through
`dnsp_record_from_rpc()` and the public `dnsp_record_get()`. For zero/one-node
arrays it also runs the real `dnsp_records_list()` with only the RPC boundary
replaced by a decoder of the fixture. The raw response and file buffer are freed
before checking the resulting record views, to test their independent storage.

These are tests of internal implementation sources, like the existing internal
tests, not a new binary-input API of the installed shared library. Internal NDR
symbols remain private. All tests are offline and assert even with `NDEBUG`.

The **21 offline scenarios** cover all nine readable record types, TXT parts
including an empty part and a 255-byte part, zero TTL, SOA timers, empty results,
multiple records and multiple nodes. They also check rejection of truncated
headers/payloads and trailing record data.

The public metadata accessor is checked alongside record values, after the
decoded RPC storage has been freed. `record_metadata` additionally derives an
NDR32 header with a nonzero timestamp and unknown flag bits from `record_a.bin`
in memory; it creates no new fixture and uses no libdnsp encoder for its input.
The frozen vectors' nonzero `dwSerial` tests decoding only: this RPC-header
field is ignored by the public API and is zero in outgoing requests, as required
by MS-DNSP. It is not the SOA serial number in the payload.

Two further in-memory derivatives change only the type field of the frozen
CNAME vector. DNAME is accepted by NDR but rejected by libdnsp conversion with
NOT_SUPPORTED; the previous local value remains intact. A type absent from the
IDL union fails earlier with NDR_ERR_BAD_SWITCH. Samba's status translation maps
that error and other decoding failures to the same NTSTATUS on the tested SDKs.
The RPC wrapper receives that status, not the original NDR reason. These cases
do not add RR support, skip records, alter the frozen vectors or send malformed
data to a server.

From the repository root, after configuring with `DNSP_BUILD_TESTS=ON`:

```sh
cmake --build build --parallel
ctest --test-dir build -L ndr --output-on-failure
```

Python and its Samba bindings are **not** needed to configure, compile or run
these C tests. CMake does not run the generator, contact a DC or rewrite fixtures:
a changing encoder must not silently change its own expected input data.
A missing or unreadable binary is a test failure, not a skipped test.

## Verify or regenerate the reference

Fixture maintenance requires Python 3 and the installed Samba Python bindings.
The script requires exactly `4.22.11-alt4` by default, rather than silently
changing the reference to whichever Samba is installed.

Check the committed files without changing anything:

```sh
python3 -B tests/fixtures/ndr/generate.py --check tests/fixtures/ndr
```

Create candidate replacements in a **new directory**; existing directories are
rejected to avoid overwriting reference or user files:

```sh
python3 -B tests/fixtures/ndr/generate.py --output build/ndr-candidate
diff -u tests/fixtures/ndr/manifest.json build/ndr-candidate/manifest.json
```

The output contains only `.bin` files and `manifest.json`. Review the manifest
and binary differences before copying those files into this directory. Keep
`generate.py` and the explicit expectations in `tests/ndr.c` consistent, and run
the C tests before committing the update. Never regenerate expected bytes as
part of the ordinary test run.

To propose another reference release, pass `--reference-version VERSION`
explicitly and use a new output directory. Updating the default reference also
requires editing `REFERENCE_VERSION`, regenerating the manifest and reviewing
the documentation. A byte change is something to investigate, not automatically
accept as correct.

## Limits

The oracle is one fixed Samba build; its codecs share their upstream IDL and
implementation ancestry with libdnsp. These fixtures provide regression and
compatibility checks, not an independent proof of the protocol specification.
The generator's own unpack/repack check is only a sanity check; it is not the C
test's oracle.

Coverage is limited to record and record-array structure buffers. It does not
cover complete `DnssrvEnumRecords2` replies, zone-property replies, RPC request
framing, authentication, sockets, access checks or behavior of different DC
versions. Real Samba 4.22/4.23 acceptance remains a separate live-test task.
