# Samba files used by libdnsp

This directory contains a small, pinned subset of Samba sources. The IDL files
describe DNS data and RPC calls. Samba's PIDL tool turns them into C encoders,
decoders and RPC client code, which libdnsp builds against the Samba SDK.

| Path | Purpose |
|---|---|
| `idl/4.19/`, `idl/4.21/`, `idl/4.22/` | Complete IDL snapshots for different SDK versions. |
| `ndr/4.19/`, `ndr/4.20/` | SDK-selected hand-written NDR helpers and declarations that PIDL-generated code needs. |
| `composite.h` | A private connection-context layout needed to wait for connection completion with a timeout. |

Original license and copyright notices are retained. The GPLv3 text is in
`LICENSE.md` at the repository root. These private headers are not installed
as part of libdnsp's public API.

## How the build chooses IDL

With `DNSP_IDL_VARIANT=AUTO`, CMake reads `samba/version.h` from the SDK used
for the build. It does not use the version of the remote domain controller.

| Samba SDK | IDL directory |
|---|---|
| 4.19–4.20 | `idl/4.19/` |
| 4.21 | `idl/4.21/` |
| 4.22 or newer | `idl/4.22/` |
| Older than 4.19 | Configuration fails. |

This table describes selection, not a guarantee of compatibility with every
SDK release. See `TESTING.md` at the repository root for coverage and limitations.
For compatibility checks, select `DNSP_IDL_VARIANT=4.19`, `4.21` or `4.22` explicitly.

PIDL must understand the selected snapshot and load its matching Perl modules.
The 4.22 snapshot uses `headerhelper` and needs PIDL 4.22 or newer. CMake finds
`pidl` in `PATH`; use `PIDL_EXECUTABLE` to select another installed generator.
Do not use `pidl --version` to identify its Samba release: it reports an
internal version such as `0.02`.

Use a PIDL compatible with the build SDK. Generated C signatures are kept as
emitted by PIDL, not rewritten to match the SDK.

On every configuration, CMake checks generation of both IDLs in
`<build>/CMakeFiles/pidl-check/`. If it fails, configuration stops and the
diagnostic is saved in `output.log` in that directory. There is no automatic
fallback to an older snapshot.

The build generates its actual C files in `<build>/generated/gen_ndr/`:

- `dnsp.idl`: `--header --ndr-parser`;
- `dnsserver.idl`: `--header --ndr-parser --client`;
- `misc.idl` is imported; the SDK provides its shared NDR types and codecs.

All inputs are local. Configuration and compilation download nothing, and
generated files are not stored in Git.

## How the build chooses NDR helpers

Each helper directory contains `ndr_dnsp.h`, `ndr_dnsserver.h` and
`ndr_dnsserver.c`. CMake selects the complete set from the build SDK version:

| Samba SDK | Helper directory | NDR flag parameter |
|---|---|---|
| 4.19 | `ndr/4.19/` | `int` |
| 4.20 or newer | `ndr/4.20/` | `ndr_flags_type` |

The directory names identify the minimum SDK version for each set, not the IDL
variant. In particular, SDK 4.20 uses IDL 4.19 but helpers 4.20. Overriding
`DNSP_IDL_VARIANT` does not change the helper selection.

The selected headers are copied without changes to
`<build>/generated/samba/ndr/`, keeping the generated include paths stable.
The library and NDR tests compile `ndr_dnsserver.c` from the same selected
source directory. There are no compatibility typedefs or generated-signature
rewrites, and these private headers are not installed.

## Local changes to Samba code

The IDL snapshots are copied **without changes**. The C helpers and generated
code need a few build-time adjustments:

- `cmake/GenerateNdr.cmake` rewrites source-tree includes:
  `"gen_ndr/..."` becomes `<gen_ndr/...>`,
  `"../librpc/ndr/ndr_*.h"` becomes `<samba/ndr/ndr_*.h>`, and
  `"lib/util/time.h"` / `"lib/util/data_blob.h"` become `<util/...>`.
- Each version of `ndr_dnsserver.c` has adapted includes and formatting.
  Its four functions handle record arrays and TXT strings whose size is
  determined by the enclosing NDR buffer; PIDL does not generate them.
- `composite.h` has adapted dependencies and omits unused declarations.
  The public SDK declares the connection send/receive functions but does not
  install this context layout. libdnsp still relies on that internal layout.

These adjustments do not change the wire format or NDR algorithms. Each helper
set retains its upstream function signatures and flag type.

libdnsp does not link directly to `libndr-samba-private-samba.so`; the remaining
DNSP helpers come from the public `ndr_nbt` library. Public Samba libraries can
still pull in private libraries as transitive dependencies.

Client configuration uses `lpcfg_load_no_global` to avoid publishing the client's
loadparm context as process-global state. Some SDKs export this function without
declaring it in the installed `param.h`; libdnsp keeps its declaration private
and verifies linkage during configuration. A missing symbol is a configuration
error, not a reason to fall back to the global loader.

## Source references and checksums

Paths below are relative to this directory. Each IDL snapshot contains four
files copied byte-for-byte from Samba's `librpc/idl/` directory.

### IDL 4.22: ALT Samba 4.22.11-alt4, p11

- Repository: <https://git.altlinux.org/gears/s/samba.git>
- Ref: `v4.22.11-alt4`
- Pinned object: `27e73a469d7b9cfc3b80c6984e9ab0bf4adf9497`
- Package commit: `e5f00221b0158f13b819964d84a6515454eed595`

| File | SHA256 |
|---|---|
| `idl/4.22/dnsp.idl` | `03e3c8531c39494bd0a087d520f3e2875ad612eef4e0d9cd234e5bc98a914485` |
| `idl/4.22/dnsserver.idl` | `9be3ec59e518029504c8688cbc706eb66ff3942ec75ab609e03bf085e28f85c1` |
| `idl/4.22/misc.idl` | `cddb591e9ae751c9500154b542b1221be44d228f966e5874f373d59621eaf63b` |
| `idl/4.22/idl_types.h` | `43c86a61eda1e8e2cabdb713e2aee159790d49207b0487828f632206cc994f89` |

### IDL 4.21: upstream Samba 4.21.10

- Repository: <https://github.com/samba-team/samba>
- Tag: `samba-4.21.10`
- Commit: `63a935cbc8fd6a30949bf48ba957f7f97a80ab57`

| File | SHA256 |
|---|---|
| `idl/4.21/dnsp.idl` | `167aaa7ecc4ebada2ad1c71f2bd859d52257a097cc6c15c9417ca1a962e1c049` |
| `idl/4.21/dnsserver.idl` | `9be3ec59e518029504c8688cbc706eb66ff3942ec75ab609e03bf085e28f85c1` |
| `idl/4.21/misc.idl` | `d3244ca01a0cc40ed7fdd64969db78bbcdd4959b83e53f638915a366810ff1c8` |
| `idl/4.21/idl_types.h` | `43c86a61eda1e8e2cabdb713e2aee159790d49207b0487828f632206cc994f89` |

### IDL 4.19: upstream Samba 4.19.9

- Repository: <https://github.com/samba-team/samba>
- Tag: `samba-4.19.9`
- Commit: `7eabe40bfe551ae5fba043e6ca7ca529593a61de`

| File | SHA256 |
|---|---|
| `idl/4.19/dnsp.idl` | `167aaa7ecc4ebada2ad1c71f2bd859d52257a097cc6c15c9417ca1a962e1c049` |
| `idl/4.19/dnsserver.idl` | `9be3ec59e518029504c8688cbc706eb66ff3942ec75ab609e03bf085e28f85c1` |
| `idl/4.19/misc.idl` | `d3244ca01a0cc40ed7fdd64969db78bbcdd4959b83e53f638915a366810ff1c8` |
| `idl/4.19/idl_types.h` | `83401e8040e8530dd913efe3dfb42c8bc4ab50291b752a41a8a7f24cbfd89a87` |

The 4.19 and 4.21 `.idl` files are identical, but 4.19's `idl_types.h` lacks
`STR_NO_EMBEDDED_NUL` and `secret_u16string`. Between 4.21 and 4.22,
`dnsserver.idl` and `idl_types.h` are identical; `dnsp.idl` differs only in
`headerhelper`, while `misc.idl` also differs in `KRB5_EDATA_NTSTATUS`.
Keep complete snapshots rather than mixing files or editing out attributes.

### NDR helpers 4.19

- Local directory: `ndr/4.19/`
- Source: upstream Samba, `librpc/ndr/`
- Tag: `samba-4.19.9`
- Commit: `7eabe40bfe551ae5fba043e6ca7ca529593a61de`

| File | Original SHA256 |
|---|---|
| `ndr_dnsp.h` | `a579c6c1b87ba6b068acb26654b9774cd017824166cc4d9f6909961248a9108e` |
| `ndr_dnsserver.h` | `95bdb82c526d782e6456a2f873cefe01b2e4a0e20c3a8c7599e24f1d0a0f4df6` |
| `ndr_dnsserver.c` | `603f7f04fa6fb297098965973a648b3c825f7cb6b5ab0f24176c0fa3798947ce` |

### NDR helpers 4.20

- Local directory: `ndr/4.20/`
- Source: upstream Samba, `librpc/ndr/`
- Tag: `samba-4.20.8`
- Commit: `74506c7ad6caa0127e34b40b437c1dd2cb530c72`

These three upstream files are also byte-identical in `samba-4.21.10` and
`samba-4.22.11`, so no duplicate sets are needed for those SDKs.

| File | Original SHA256 |
|---|---|
| `ndr_dnsp.h` | `6ce6e3e219c553124ff0f644d9efac7ab45dca6da8e7ba550afe624cd1aab282` |
| `ndr_dnsserver.h` | `08f970755b9c1141c76c873c64e012bf16afd56e6561b90af9395179a337d0c4` |
| `ndr_dnsserver.c` | `481ce7783fdf229be45ddf95f32df1ecc38b698edd5eea91d4eca5263b24aec8` |

Both sets' headers are copied byte-for-byte. The C files have only the local
include, comment and formatting adaptations described above; the table hashes
identify the original upstream files, not the adapted C copies.

### Connection context

`composite.h` comes from `source4/libcli/composite/composite.h` in the pinned
ALT Samba object listed under IDL 4.22 above.

### Generators used for verification

The snapshots have been generated with upstream PIDL 4.19.9 and 4.20.8,
ALT PIDL 4.21.9-alt4.p11.1, and ALT PIDL 4.22.11-alt4, each with its own
Perl modules. This does not by itself verify the corresponding older SDKs.
The verified 4.22 package was `samba-pidl-4.22.11-alt4.noarch.rpm`, signed by
ALT key `925E1FF4`, with SHA256
`7706915d5949ee147cbd1e93034dc7ee663cabaa90eb4ef38edfa575b675a034`.

## Updating these files

Keep IDL snapshots, helper declarations, PIDL requirements and build
dependencies consistent. Preserve upstream notices, record source revisions
and hashes, review local adaptations, and regenerate in the build directory.
