# Fixed Samba NDR vectors

These **21 offline tests** decode **15 binary vectors** from Samba
`4.22.11-alt4`. They exercise the NDR (Network Data Representation) decoder
before libdnsp converts the decoded structures to public record values.

## Run the tests

From the repository root with the [build dependencies](../../../TESTING.md#requirements-and-compatibility):

```sh
cmake --preset local
cmake --build --preset local --target dnsp_test_ndr --parallel
ctest --preset local -L ndr
```

The C tests need no Python, domain controller or credentials.
[CTest](../../CMakeLists.txt) passes `dnsp_test_ndr` a case name and the
absolute path to a committed `.bin` file. A missing or unreadable file fails
the test. The build never regenerates the vectors.

## What the vectors contain

Each file holds one `DNS_RPC_RECORD` or `DNS_RPC_RECORDS_ARRAY` in
little-endian NDR32, without an RPC transport header or authentication data.
The empty array is intentionally **zero bytes**.

| Files | Data exercised |
|---|---|
| `record_a.bin`, `record_aaaa.bin` | IPv4 and IPv6 records |
| `record_cname.bin`, `record_ptr.bin`, `record_ns.bin` | Mixed case and optional final dots |
| `record_mx.bin` | Preference and exchanger |
| `record_srv.bin` | Priority, weight, port, target and zero TTL |
| `record_txt.bin` | Three parts, including an empty middle part |
| `record_txt_long.bin` | One 255-byte part |
| `record_soa.bin` | Names and timers; record TTL differs from minimum TTL |
| `array_empty.bin` | No nodes |
| `array_empty_node.bin` | One node with children but no records |
| `array_single.bin` | One node with one A record |
| `array_multiple_records.bin` | One node with A, AAAA and TXT records |
| `array_children.bin` | Three nodes with different name lengths and record counts |

## What the tests check

```text
.bin → NDR decoder → Samba structures → libdnsp conversion → public values
```

[tests/ndr.c](../../ndr.c) compiles against the same PIDL-generated codecs
and SDK-selected [NDR helpers](../../../TESTING.md#idl-and-pidl-selection)
as the library. It checks decoded fields, `dnsp_record_from_rpc()` and
`dnsp_record_get()`. Internal NDR symbols remain private.

For arrays with zero or one node, `dnsp_records_list()` reads the decoded
fixture in place of an RPC reply. The tests free the input buffer and decoded
storage before checking the resulting views and metadata. Assertions remain
active with `NDEBUG`.

### Six cases derived in memory

| Case | Expected result |
|---|---|
| `truncated_record` | Reject every strict prefix of `record_a.bin`. |
| `truncated_array` | Reject every nonempty strict prefix of `array_single.bin`. The empty array is valid. |
| `trailing_record` | Reject extra bytes after the A record. |
| `record_metadata` | Preserve a nonzero timestamp and unknown flag bits on read; omit server metadata on write. |
| `record_dname_unsupported` | NDR decodes DNAME; conversion returns `NOT_SUPPORTED` and preserves the previous record. |
| `record_unknown_type` | An unknown IDL union tag fails during decoding with `NDR_ERR_BAD_SWITCH`. |

The metadata case changes the A record header. The header's `dwSerial` is
ignored by the public API and zero on write, unlike the SOA serial in RDATA.
The last two cases change only the CNAME type field. On the tested SDKs,
Samba maps several decoding errors to the same NTSTATUS, so the RPC wrapper
cannot distinguish them.

## Verify or regenerate the reference

Only maintenance requires Python 3 and Samba bindings (`python3-module-samba`
on ALT). [generate.py](generate.py) builds fixed Samba objects and serializes
them with `samba.ndr.ndr_pack()` from the installed Samba, without loading
libdnsp. The default reference version must match exactly.

**Verify** the committed vectors and [manifest](manifest.json) without writing:

```sh
python3 -B tests/fixtures/ndr/generate.py --check tests/fixtures/ndr
```

**Regenerate** into a new directory. The script refuses an existing path.

```sh
python3 -B tests/fixtures/ndr/generate.py --output build/ndr-candidate
diff -u tests/fixtures/ndr/manifest.json build/ndr-candidate/manifest.json
```

The manifest records the Samba version, encoding, generator SHA-256 and each
vector's type, inputs, size and SHA-256. Review manifest and binary changes
before replacing files. The C tests use explicit expectations rather than
reading the manifest.

To evaluate another Samba release, pass `--reference-version VERSION`. To
adopt it, update `REFERENCE_VERSION`, regenerate, review the expectations in
`tests/ndr.c`, update this guide and rerun the tests.

## Limits

The reference encoder and decoder share upstream IDL and code. These vectors
check compatibility with one Samba build. The generator's unpack/repack
check alone does not establish protocol correctness.

Coverage stops at record and array buffers. It excludes full
`DnssrvEnumRecords2` replies, zone properties, RPC framing, authentication,
sockets and access checks. See [live tests](../../../TESTING.md#live-tests-manual-opt-in)
for checks against real servers.
