# Changelog

## 0.0.1-alt1

Initial release of libdnsp, a synchronous C library for DNS administration on
Samba AD domain controllers over MS-DNSP.

### Compatibility with earlier development builds

**Rebuild applications that use `dnsp_node_info`.** The structure now reports
counts instead of presence flags. Counts can exceed one.

| Previous field | Replacement | Equivalent presence check |
|---|---|---|
| `has_records` | `record_count` | `record_count != 0` |
| `has_children` | `child_count` | `child_count != 0` |

### Connections and authentication

- `dnsp_client_open()` establishes an encrypted RPC connection using an
  explicit Kerberos credential cache or NTLM credentials. Kerberos failures
  do not trigger NTLM fallback. The application retains ownership of the cache.

- Each client is bound to the thread that opened it. Calls on the same client
  must not overlap. Connection and request timeouts are independent; the
  request timeout applies to each RPC in a compound operation.

- Each client loads its own Samba configuration without replacing the
  application's global settings. A missing `smb.conf` selects the defaults;
  an unreadable or malformed file causes the connection attempt to fail.

### Zones and tree navigation

- `dnsp_zones_list()` enumerates forward and reverse zones. `dnsp_zone_query()`
  retrieves basic settings and extended properties in one `ZoneInfo` RPC.
  The directory DN is available only through the detailed query.

- `dnsp_zone_get_properties()` exposes aging, scavenging, zone transfers,
  notifications, forwarding, storage and server status without another RPC.

- `dnsp_name_equal()` matches DNS names independently of ASCII case and the
  optional final dot. It can match zones on one server or nodes in one zone.

- `dnsp_zone_info_equal()` compares all basic zone fields. The optional
  directory DN must match byte for byte, without LDAP normalization.

- `dnsp_zone_properties_equal()` compares all extended properties, including
  server status. IP addresses must match by numeric value in server order.

- `dnsp_zone_create()` creates AD-integrated primary zones with domain or
  forest scope. Defaults are domain scope, secure dynamic updates and aging
  disabled. `dnsp_zone_delete()` rejects non-AD zones and both cache types,
  protecting root hints even when Samba reports them as AD-integrated.

- `dnsp_nodes_list()` returns immediate children with zone-relative names.
  Samba omits records for branches, so each branch requires one additional
  RPC to count its own records. Counts include types that Samba can decode
  even when libdnsp cannot represent their values.

- `dnsp_node_info_equal()` compares the zone-relative name, record count
  and immediate child count. It does not inspect records or descendants.

### Resource records

- `dnsp_records_list()` reads one owner's records by type or `DNSP_TYPE_ALL`.
  It returns all matches or fails. An existing owner with no matches yields
  an empty list; a missing owner yields `DNSP_ERROR_NODE_NOT_FOUND`.

- The API supports adding, replacing and deleting A, AAAA, CNAME, MX, PTR,
  SRV and TXT records. NS and SOA are read-only on the server.

- `dnsp_record_update_ttl()` changes the TTL of one matching record in a
  single RPC. Neither a TTL change nor a full replacement updates local copies.

- `dnsp_record_view_equal()` compares type and RDATA. `compare_ttl = true`
  also compares `ttl_seconds`. The SOA minimum TTL is always part of RDATA.
  DNS names compare independently of case and the optional final dot. IP
  addresses compare numerically. TXT parts must match in order, length and bytes.

- `dnsp_record_get_metadata()` exposes server flags and the aging timestamp
  separately from editable values. `available == 0` means no server metadata;
  a zero timestamp with `available == 1` identifies a static record.

- `dnsp_record_metadata_equal()` compares availability and, when available,
  the timestamp and all flag bits. Two unavailable metadata values compare equal.

- Zone snapshots and lists remain valid after `dnsp_client_close()`. List
  entries are read-only. `dnsp_record_create()` deep-copies a view into an
  editable record. A successful `dnsp_record_set()` invalidates prior views;
  a failed replacement preserves them.

### Writes and error handling

- `dnsp_record_rename()` moves one record within a zone. It matches the
  source by type and RDATA, ignoring TTL, then adds the record at the new
  owner with the supplied TTL. If deleting the original fails, both copies
  may remain.

- `dnsp_address_ptr_create()` adds an A or AAAA record followed by its PTR.
  Both zones must exist on the same server. An omitted reverse zone selects
  the most specific match. If the PTR write fails, the address remains.

- Zone creation, record moves and address/PTR creation are non-atomic. Each
  write has its own `dnsp_step_result`, including status and diagnostics.

- `DNSP_ERROR_PARTIAL_SUCCESS` means the first write succeeded and the second
  failed. `DNSP_ERROR_OUTCOME_UNKNOWN` means a write may have taken effect.
  A safe retry requires a fresh read. libdnsp does not retry or roll back writes.

- `dnsp_error` preserves native NTSTATUS, WERROR and Kerberos codes. Session
  expiration, expired credentials and cache access failures have distinct
  statuses.

### Fixes

- Fixed repeated zone suffix removal during tree navigation, record moves
  and PTR creation. A relative owner identical to the zone name now returns
  `DNSP_ERROR_NOT_SUPPORTED` because Samba maps it to the apex.

- Made DNS name normalization and comparison independent of process locale.

- Fixed a crash when Samba failed to store NTLM credentials and a race that
  could mix diagnostic messages from concurrent clients.

### Build and integration

- Public C11 headers support C++ consumers without exposing Samba or Qt types.
  The development package provides the CMake target `LibDnsp::dnsp` and the
  `libdnsp` pkg-config module.

- CMake selects bundled IDL and NDR helpers based on the Samba SDK version
  (4.19+) and checks PIDL compatibility at configure time. The default IDL
  for SDK 4.22 and newer requires PIDL 4.22 or newer.

- Bundled NDR helpers replace direct linkage to Samba's private NDR library.

- A client built with Samba SDK 4.22.11 passed Kerberos read and write tests
  against Samba AD DCs 4.19.9, 4.22.11 and 4.23.13. A separate check verified
  [zone and record replication](TESTING.md#cross-dc-replication) across all
  three versions.

- [C++17 and Qt 5/6 examples](examples/cpp17/README.md) cover ownership,
  matching names, comparing snapshots and passing data from a worker to the UI.
  The optional [developer CLI](cli_tools/README.md) runs from the build tree.
