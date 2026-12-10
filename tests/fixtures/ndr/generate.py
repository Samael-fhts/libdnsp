#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate or verify fixed NDR fixtures using installed Samba, not libdnsp."""

import argparse
import hashlib
import json
from pathlib import Path
import sys


# Do not create bytecode files when importing the system reference implementation.
sys.dont_write_bytecode = True

REFERENCE_VERSION = "4.22.11-alt4"
RECORD_HEADER = {"dwFlags": 240, "dwSerial": 42,
                 "dwTimeStamp": 0, "dwReserved": 0}

RECORDS = (
    {"case": "record_a", "type": "A", "ttl": 300,
     "data": {"address": "192.0.2.10"}},
    {"case": "record_aaaa", "type": "AAAA", "ttl": 301,
     "data": {"address": "2001:db8::1"}},
    {"case": "record_cname", "type": "CNAME", "ttl": 302,
     "data": {"target": "Target.Example.ORG"}},
    {"case": "record_ptr", "type": "PTR", "ttl": 303,
     "data": {"target": "Host.Example.ORG."}},
    {"case": "record_mx", "type": "MX", "ttl": 654,
     "data": {"preference": 23, "exchange": "MAIL.Example.Org"}},
    {"case": "record_srv", "type": "SRV", "ttl": 0,
     "data": {"priority": 10, "weight": 20, "port": 389,
              "target": "DC.Example.ORG."}},
    {"case": "record_txt", "type": "TXT", "ttl": 600,
     "data": {"strings": ["first", "", "third part"]}},
    {"case": "record_ns", "type": "NS", "ttl": 3600,
     "data": {"target": "NS1.Example.ORG."}},
    {"case": "record_soa", "type": "SOA", "ttl": 7200,
     "data": {"primary": "NS1.Example.ORG", "administrator": "HostMaster.Example.ORG.",
              "serial": 2026121001, "refresh": 900, "retry": 600,
              "expire": 86400, "minimum_ttl": 300}},
    {"case": "record_txt_long", "type": "TXT", "ttl": 601,
     "data": {"strings": ["x" * 255]}},
)

ARRAYS = (
    {"case": "array_empty", "nodes": []},
    {"case": "array_empty_node", "nodes": [
        {"name": "branch", "children": 2, "records": []}]},
    {"case": "array_single", "nodes": [
        {"name": "www", "children": 0, "records": ["record_a"]}]},
    {"case": "array_multiple_records", "nodes": [
        {"name": "www", "children": 0,
         "records": ["record_a", "record_aaaa", "record_txt"]}]},
    {"case": "array_children", "nodes": [
        {"name": "a", "children": 1, "records": []},
        {"name": "www", "children": 0,
         "records": ["record_a", "record_aaaa", "record_txt"]},
        {"name": "_ldap._tcp", "children": 0, "records": ["record_srv"]}]},
)


def build_fixtures(reference_version):
    try:
        import samba
        from samba.dcerpc import dnsserver, dnsp
        from samba.ndr import ndr_pack, ndr_unpack
    except ImportError as error:
        raise RuntimeError(
            "Installed Samba Python bindings are required for fixture maintenance "
            "(ALT: python3-module-samba), not for building or running C tests"
        ) from error

    if samba.version != reference_version:
        raise RuntimeError(
            f"Expected Samba {reference_version}, found {samba.version}; "
            "use --reference-version explicitly when proposing a new reference"
        )

    def name(text):
        value = dnsserver.DNS_RPC_NAME()
        value.str = text
        return value

    def record(specification):
        value = dnsserver.DNS_RPC_RECORD()
        value.wType = getattr(dnsp, "DNS_TYPE_" + specification["type"])
        value.dwTtlSeconds = specification["ttl"]
        for field, number in RECORD_HEADER.items():
            setattr(value, field, number)

        kind = specification["type"]
        data = specification["data"]
        if kind in ("A", "AAAA"):
            value.data = data["address"]
        elif kind in ("CNAME", "PTR", "NS"):
            value.data = name(data["target"])
        elif kind == "MX":
            payload = dnsserver.DNS_RPC_RECORD_NAME_PREFERENCE()
            payload.wPreference = data["preference"]
            payload.nameExchange = name(data["exchange"])
            value.data = payload
        elif kind == "SRV":
            payload = dnsserver.DNS_RPC_RECORD_SRV()
            payload.wPriority = data["priority"]
            payload.wWeight = data["weight"]
            payload.wPort = data["port"]
            payload.nameTarget = name(data["target"])
            value.data = payload
        elif kind == "TXT":
            payload = dnsserver.DNS_RPC_RECORD_STRING()
            payload.count = len(data["strings"])
            payload.str = [name(text) for text in data["strings"]]
            value.data = payload
        elif kind == "SOA":
            payload = dnsserver.DNS_RPC_RECORD_SOA()
            payload.NamePrimaryServer = name(data["primary"])
            payload.ZoneAdministratorEmail = name(data["administrator"])
            payload.dwSerialNo = data["serial"]
            payload.dwRefresh = data["refresh"]
            payload.dwRetry = data["retry"]
            payload.dwExpire = data["expire"]
            payload.dwMinimumTtl = data["minimum_ttl"]
            value.data = payload
        else:
            raise RuntimeError(f"Unsupported reference record type: {kind}")

        return value

    record_specs = {specification["case"]: specification for specification in RECORDS}
    payloads = {}
    entries = []

    def add(specification, value):
        filename = specification["case"] + ".bin"
        payload = ndr_pack(value)
        # Sanity-check the reference, not the expected results of the C tests.
        # C assertions are written independently in tests/ndr.c.
        if ndr_pack(ndr_unpack(type(value), payload)) != payload:
            raise RuntimeError(f"Reference round trip changed {filename}")

        payloads[filename] = payload
        entries.append({
            "case": specification["case"],
            "file": filename,
            "ndr_type": type(value).__name__,
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "input": specification,
        })

    for specification in RECORDS:
        add(specification, record(specification))

    for specification in ARRAYS:
        nodes = []
        for node_spec in specification["nodes"]:
            node = dnsserver.DNS_RPC_RECORDS()
            node.dnsNodeName = name(node_spec["name"])
            node.dwFlags = 0
            node.dwChildCount = node_spec["children"]
            node.wRecordCount = len(node_spec["records"])
            node.records = [record(record_specs[case]) for case in node_spec["records"]]
            nodes.append(node)

        value = dnsserver.DNS_RPC_RECORDS_ARRAY()
        value.count = len(nodes)
        value.rec = nodes
        add(specification, value)

    manifest = {
        "format_version": 1,
        "reference": {
            "implementation": "Samba",
            "version": samba.version,
            "module": "samba.dcerpc.dnsserver",
            "encoding": "NDR32, little-endian (native ndr_pack defaults)",
            "scope": "Structure buffers, not complete RPC messages or LDAP dnsRecord values",
        },
        "generator": "generate.py",
        "generator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "record_header": RECORD_HEADER,
        "fixtures": entries,
    }
    payloads["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    return payloads


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path, help="write to a new, nonexistent directory")
    mode.add_argument("--check", type=Path, help="compare an existing fixture directory without writing")
    parser.add_argument("--reference-version", default=REFERENCE_VERSION,
                        help="required installed Samba version (override deliberately for updates)")
    arguments = parser.parse_args()

    if arguments.output is not None and arguments.output.exists():
        parser.error(f"Output already exists: {arguments.output}; choose a new directory")

    try:
        payloads = build_fixtures(arguments.reference_version)
        if arguments.check is not None:
            expected_bins = {name for name in payloads if name.endswith(".bin")}
            actual_bins = {path.name for path in arguments.check.glob("*.bin")}
            if expected_bins != actual_bins:
                raise RuntimeError("Fixture .bin file set differs from the generator")

            mismatches = [name for name, data in payloads.items()
                          if not (arguments.check / name).is_file()
                          or (arguments.check / name).read_bytes() != data]
            if mismatches:
                raise RuntimeError("Reference differs: " + ", ".join(mismatches))

            print(f"PASS: {len(expected_bins)} fixtures and manifest match Samba "
                  f"{arguments.reference_version}; no files changed")
        else:
            arguments.output.mkdir(parents=True, exist_ok=False)
            for name, data in payloads.items():
                (arguments.output / name).write_bytes(data)
            print(f"Generated {len(payloads) - 1} fixtures and manifest with Samba "
                  f"{arguments.reference_version} in {arguments.output}")
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"error: {error}\n")


if __name__ == "__main__":
    main()
