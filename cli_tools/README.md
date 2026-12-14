# Developer CLI: dnsp-tool

`dnsp-tool` is a small C11 consumer of the public libdnsp API for manual work
with zones, DNS-tree nodes and resource records. It uses no private or Samba
headers, adds no CLI dependencies, and has no separate automated test suite.

It is **built only on request, never installed, and not included in the RPMs**.
It is not a replacement for the existing library tests or a production DNS
administration console.

## Build from the repository

Clone/check out libdnsp and run these commands from its root:

```sh
cmake -S . -B build/dev -DDNSP_BUILD_TOOLS=ON
cmake --build build/dev --target dnsp-tool --parallel
```

The executable is `build/dev/cli_tools/dnsp-tool`. Building this target also
builds the library; CMake's build-tree runtime path finds that library without
installing it in `/usr` or setting `LD_LIBRARY_PATH`. Keep the build tree intact
when running the program. This assumes build RPATH has not been disabled.

The ordinary libdnsp build dependencies still apply: CMake, a C11 compiler,
Samba SDK, compatible PIDL and the other development libraries described in
[TESTING.md](../TESTING.md). C++ is needed only if you separately enable the
library tests. An installed `libdnsp-devel` alone is not enough for this
build-from-source mode; standalone CLI configuration is not provided.

`DNSP_BUILD_TOOLS` defaults to `OFF` and requires `DNSP_BUILD_LIBRARY=ON`.
Neither the RPM spec nor the install rules enable or install the CLI.

```sh
./build/dev/cli_tools/dnsp-tool --help
```

## Kerberos credentials

Every network command requires **both** `--server` and `--ccache`. Options must
appear before the command. Use the DC's FQDN for Kerberos service identification.

`--ccache` takes an explicit Kerberos credential-cache identifier, for example
`FILE:/path/to/test-ccache`, not a password, principal, raw ticket or `.kirbi`
file. Other cache types depend on the installed Kerberos/Samba support. The tool
does not select the default cache or fall back to NTLM. It does not invoke
`kinit`, renew tickets, change passwords, or destroy the selected cache.

Connections use sealed MS-DNSP RPC over TCP, not LDAP or ordinary DNS queries.
Working DNS and Kerberos alone do not prove that the RPC endpoint is reachable.

Obtain credentials yourself. For example, on a dedicated test domain, create a
fresh private FILE cache without modifying the application's/default cache:

```sh
cache_file=$(mktemp "${XDG_RUNTIME_DIR:?}/dnsp-cli-XXXXXX")
CCACHE="FILE:$cache_file"
kinit -c "$CCACHE" tester@EXAMPLE.ORG
```

`XDG_RUNTIME_DIR` must name your private runtime directory. Continue only after
`kinit` succeeds. The selected cache may acquire service tickets during normal
Kerberos use; it remains application-owned and is not deleted by the CLI.

For shorter examples below, set the executable and test server once:

```sh
CLI="$PWD/build/dev/cli_tools/dnsp-tool"
DC=dc.example.org
```

## Read commands

```sh
"$CLI" --server "$DC" --ccache "$CCACHE" zones
"$CLI" --server "$DC" --ccache "$CCACHE" zone-info example.org
```

| Command | Result |
|---|---|
| `zones` | Forward/reverse zone summaries: name, type, direction, AD integration |
| `zone-info ZONE` | Basic and additional zone properties, covering the attributes printed by `samba-tool dns zoneinfo` |
| `nodes ZONE PARENT` | Immediate children with 0/1 `HAS_RECORDS` / `HAS_CHILDREN`, derived from the library's node counts |
| `records ZONE OWNER [TYPE]` | Records at one owner; type defaults to `ALL` |

Zone summaries are not substitutes for `zone-info`. `nodes` and `records` are
**not recursive**. A node may have children but no records of its own. Returned
child names are relative to the whole zone, not to the enumerated parent.

```sh
"$CLI" --server "$DC" --ccache "$CCACHE" nodes example.org @
"$CLI" --server "$DC" --ccache "$CCACHE" records example.org @ SOA
"$CLI" --server "$DC" --ccache "$CCACHE" records example.org www ALL
```

`@` means the zone apex. Relative names and in-zone FQDNs follow the public
API's name rules. Use ASCII/IDNA A-labels; the CLI does not convert Unicode names.
Record types are case-insensitive. `ALL` does not silently skip unsupported
records: the library reports an error instead of returning an incomplete list.
A missing zone/owner is an error; an existing owner with no matching records
produces only the output header and succeeds.

Output is for humans, not a stable machine-readable or shell-evaluable format.
Records are printed as `TYPE`, `TTL` and type-specific data. TXT parts preserve
their order and boundaries: quotes/backslashes are escaped and non-printable or
non-ASCII bytes appear as `\xNN`. These escapes are display-only; input is the
actual bytes of each shell argument, not an escape language parsed by the CLI.

### Extended zone information

`zone-info` keeps the original eleven `key=value` lines and appends the remaining
25 zone attributes. The library obtains them in the **same ZoneInfo RPC**;
the CLI uses only the public `dnsp_zone_get_info()` and
`dnsp_zone_get_properties()` accessors. `zones`, `nodes`, `records` and all write
commands retain their output/behavior. This does not add commands to configure
aging, transfers, forwarders or other excluded server features.

| Output key | Samba `zoneinfo` attribute |
|---|---|
| `auto_created` | `fAutoCreated` |
| `data_file` | `pszDataFile` |
| `masters` | `aipMasters` |
| `transfer_policy` | `fSecureSecondaries` |
| `notify_policy` | `fNotifyLevel` |
| `secondaries` | `aipSecondaries` |
| `notify_servers` | `aipNotify` |
| `uses_wins`, `uses_nbstat` | `fUseWins`, `fUseNbstat` |
| `aging` | `fAging` |
| `no_refresh_interval_hours`, `refresh_interval_hours` | `dwNoRefreshInterval`, `dwRefreshInterval` |
| `available_for_scavenge_time_hours` | `dwAvailForScavengeTime` |
| `scavenge_servers` | `aipScavengeServers` |
| `rpc_structure_version` | `dwRpcStructureVersion` |
| `forwarder_timeout_seconds`, `forwarder_slave` | `dwForwarderTimeout`, `fForwarderSlave` |
| `local_masters` | `aipLocalMasters` |
| `directory_partition_flags` | `dwDpFlags` |
| `last_successful_soa_check`, `last_successful_transfer` | `dwLastSuccessfulSoaCheck`, `dwLastSuccessfulXfr` |
| `queued_for_background_load`, `background_loading` | `fQueuedForBackgroundLoad`, `fBackgroundLoadInProgress` |
| `last_transfer_attempt`, `last_transfer_result` | `dwLastXfrAttempt`, `dwLastXfrResult` |

Lists contain quoted numeric IPv4/IPv6 addresses, for example
`masters=["192.0.2.1", "2001:db8::1"]`. Absent and empty RPC lists both print
`[]`; an absent file name prints `data_file=unavailable`. Optional strings use
the same byte escaping as TXT, so a server-provided file name cannot inject
terminal control sequences.

Transfer policies print `any`, `ns_only`, `list_only`, `disabled` or `unknown`.
Notify policies print `disabled`, `all_secondaries`, `list_only` or `unknown`.
Directory-partition flags include the complete hexadecimal mask and recognized
names, for example `directory_partition_flags=0x00000015 [autocreated, domain_default, enlisted]`.
Unknown flag bits remain visible in the mask.

Interval/timeout units are included in their keys. Transfer/check times are
printed as raw server DWORDs, without conversion to dates or record-aging
timestamps. Zero values may mean not applicable to this zone type.
`last_transfer_result` is the server's status code; zero means success.
`rpc_structure_version` is **not the Samba release or the DC version**.

## Write commands

**Use a dedicated test DC and newly created test-owned zones, not a corporate
domain.** Every write requires `--write` before the command, otherwise it is
rejected before opening a connection. There is no interactive confirmation.
The flag permits writes; it does not prove that the selected zone is disposable.

| Command | Action |
|---|---|
| `zone-create ZONE [domain\|forest [secure\|disabled\|unsecure]]` | Create an AD-integrated primary zone, then configure dynamic updates |
| `zone-delete ZONE` | Delete the zone and **all** its DNS data |
| `record-add ZONE OWNER RECORD` | Add one resource record |
| `record-update ZONE OWNER OLD_RECORD NEW_RECORD` | Replace one matching record at the same owner |
| `record-delete ZONE OWNER RECORD` | Delete one matching record, not the entire owner or RRset |
| `record-ttl ZONE OWNER NEW_TTL RECORD` | Change the TTL of one matching record |

Zone creation defaults to domain scope, secure dynamic updates and aging
disabled. The name determines forward/reverse direction. The server supplies
the initial SOA/NS. There is no command to reconfigure an existing zone's
properties, rename an owner, automatically create a PTR with an address, or
edit NS/SOA. PTR records themselves can be added/updated/deleted explicitly.

### Record descriptions

Each `RECORD` is a sequence of shell arguments: **`TYPE TTL DATA...`**. TTL is
an unsigned 32-bit decimal number of seconds; zero is a value, not a default.

| Type | Complete description |
|---|---|
| A | `A TTL IPV4_ADDRESS` |
| AAAA | `AAAA TTL IPV6_ADDRESS` |
| CNAME | `CNAME TTL TARGET` |
| PTR | `PTR TTL TARGET` |
| MX | `MX TTL PREFERENCE EXCHANGE` |
| SRV | `SRV TTL PRIORITY WEIGHT PORT TARGET` |
| TXT | `TXT TTL COUNT STRING...` — exactly COUNT arguments |

Preference, priority, weight and port are unsigned 16-bit decimal numbers.
Targets/exchangers are **absolute DNS names**, even without a final dot; they
are never expanded with the zone name. Write types are the seven types above;
NS and SOA are read-only.

TXT COUNT is 1..255; each following argument is 0..255 bytes. Pass an empty
part as `''` and quote text containing spaces. For example, the description
`TXT 300 3 'first part' '' 'third part'` creates one TXT record with three parts,
not three records. An embedded NUL cannot be passed or stored by this API.
The explicit count makes old/new TXT descriptions unambiguous during updates,
including strings that happen to look like command options or record types.

For `record-update`, put two complete descriptions one after another, **without
a separator**. Both include their own type and TTL. For delete/TTL operations,
the description still includes TTL for consistency; use values read from the
server. It is not an optimistic-lock token: concurrent server edits are not
prevented, and the library selects records by the operation's type/data rules.

### Example: an owned test zone

Choose a genuinely unused name. A timestamp/PID is convenient, not a uniqueness
guarantee. Continue only if creation confirms both steps; do not reuse an
existing zone after `ALREADY_EXISTS` or assume partial creation was rolled back.

```sh
ZONE="dnsp-cli-$(date +%s)-$$.invalid"
"$CLI" --server "$DC" --ccache "$CCACHE" --write zone-create "$ZONE" domain secure
```

Add and read back a record:

```sh
"$CLI" --server "$DC" --ccache "$CCACHE" --write record-add "$ZONE" host A 300 192.0.2.10
"$CLI" --server "$DC" --ccache "$CCACHE" records "$ZONE" host A
```

Replace its value and change its TTL:

```sh
"$CLI" --server "$DC" --ccache "$CCACHE" --write record-update "$ZONE" host \
    A 300 192.0.2.10 A 600 192.0.2.11
"$CLI" --server "$DC" --ccache "$CCACHE" --write record-ttl "$ZONE" host \
    900 A 600 192.0.2.11
```

After confirming successful writes, read back and explicitly remove test data:

```sh
"$CLI" --server "$DC" --ccache "$CCACHE" records "$ZONE" host A
"$CLI" --server "$DC" --ccache "$CCACHE" --write record-delete "$ZONE" host A 900 192.0.2.11
"$CLI" --server "$DC" --ccache "$CCACHE" --write zone-delete "$ZONE"
```

Afterwards, including on failure, destroy **only the separate cache created
above**. This does not clean up DNS; inspect the owned zone first if a write
failed or its result was uncertain.

```sh
kdestroy -c "$CCACHE"
rm -f -- "$cache_file"
```

## Diagnostics and limits

Results go to stdout; errors go to stderr with the library status name, numeric
error source, native code and diagnostic message. Zone creation prints both
`create` and `configure_updates` step states, on failure as well as success.

Exit statuses:

- **0:** the requested operation succeeded (an empty result is not an error).
- **1:** a library, authentication, RPC/server or output-I/O failure.
- **2:** an invalid command/input or a write attempted without `--write`.

Some DNS-name checks occur inside library calls; those failures use exit 1.
There is **no automatic reconnection, retry, rollback or DNS cleanup**. A
nonzero exit does not prove that a write had no effect. In particular:

- `DNSP_ERROR_OUTCOME_UNKNOWN`: read current server state before retrying.
- `DNSP_ERROR_PARTIAL_SUCCESS`: inspect zone-creation steps; a zone may remain.
- An output error or process termination does not undo a confirmed server write.

`--connect-timeout-ms` and `--request-timeout-ms` accept unsigned 32-bit
millisecond values before the command. Zero selects the library default
(30000 ms). The request timeout is per RPC, not a total multi-step deadline;
blocking DNS/GSS work may delay observing the connection timeout.

The CLI adds no automated tests or CTest entries. Library tests remain in
`tests/`; actual CLI network behavior must be checked manually on an approved
test DC with separate credentials. Do not treat successful compilation or local
argument/help checks as proof of real server CRUD.
