#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check selected tests against deliberate defects in disposable source copies.

No source in the working tree is modified. Compilation failures, timeouts and
unrelated crashes are not counted as successful assertion-based detections.
"""

import argparse
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent
MUTATIONS = (
    ("borrow_instead_of_copy", "src/dnsp_record_convert.c",
     "dst->data.a.address = talloc_strdup(ctx, address);",
     "dst->data.a.address = (char *)text;",
     "dnsp.record.deep_copy", "strcmp(output.data.a.address"),
    ("lose_ttl", "src/dnsp_record_convert.c",
     "r->dwTtlSeconds = view->ttl_seconds;", "r->dwTtlSeconds = 0;",
     "dnsp.internal.conversions_encode", "rpc.rec.wType == DNS_TYPE_MX"),
    ("damage_on_failed_set", "src/dnsp_record_convert.c",
     "if (!copy_value(ctx, view, &copied, error)) {",
     "if (!copy_value(ctx, view, &copied, error)) {\n        record->value.type = DNSP_TYPE_ALL;",
     "dnsp.record.failed_set", "output.type == DNSP_TYPE_A"),
    ("retain_old_value", "src/dnsp_record_convert.c",
     "talloc_free(record->value_ctx);", "(void)record->value_ctx;",
     "dnsp.internal.allocation_stability", "talloc_total_blocks(record) == blocks"),
    ("delete_after_failed_add", "src/dnsp_record.c",
     "if (result.add_new.state != DNSP_STEP_SUCCEEDED) {", "if (false) {",
     "dnsp.internal.compound_stop", "error.code == DNSP_ERROR_ACCESS_DENIED"),
    ("misclassify_session", "src/dnsp_error.c",
     "STATUS_ENTRY(NT_STATUS_NETWORK_SESSION_EXPIRED, DNSP_ERROR_SESSION_EXPIRED)",
     "STATUS_ENTRY(NT_STATUS_NETWORK_SESSION_EXPIRED, DNSP_ERROR_CREDENTIALS_EXPIRED)",
     "dnsp.error.session_expiration", "error.code == expected"),
    ("read_classification_for_write", "src/dnsp_rpc.c",
     "return dnsp_rpc_status(status, result, write, error);",
     "return dnsp_rpc_status(status, result, false, error);",
     "dnsp.rpc.write_timeout", "error.code == expected"),
    ("ignore_label_boundary", "src/dnsp_name.c",
     "(a == z || absolute[a - z - 1] == '.')", "true",
     "dnsp.internal.names_owners", "!dnsp_name_in_zone(\"notexample.org\""),
)


def disable_core():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run(command, cwd):
    result = subprocess.run(command, cwd=cwd, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=180, preexec_fn=disable_core)
    return result.returncode, result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="write a JSON result file")
    args = parser.parse_args()
    results = []

    with tempfile.TemporaryDirectory(prefix="libdnsp-mutations-") as temporary:
        root = Path(temporary)
        for name in ("src", "include", "samba", "cmake", "tests"):
            shutil.copytree(ROOT / name, root / name)
        shutil.copy2(ROOT / "CMakeLists.txt", root / "CMakeLists.txt")
        # CMake reads the project version from the RPM spec.
        (root / ".gear").mkdir()
        shutil.copy2(ROOT / ".gear/libdnsp.spec", root / ".gear")

        configure = ["cmake", "-S", ".", "-B", "build", "-DDNSP_BUILD_TESTS=ON",
                     "-DCMAKE_BUILD_TYPE=Debug"]
        # Preserve the selected installed generator without copying build output.
        if os.environ.get("PIDL_EXECUTABLE"):
            configure.append("-DPIDL_EXECUTABLE=" + os.environ["PIDL_EXECUTABLE"])
        if os.environ.get("DNSP_IDL_VARIANT"):
            configure.append("-DDNSP_IDL_VARIANT=" + os.environ["DNSP_IDL_VARIANT"])
        targets = ["cmake", "--build", "build", "--parallel", "2", "--target",
                   "dnsp_test_local", "dnsp_test_internal", "dnsp_test_error", "dnsp_test_rpc"]
        for command in (configure, targets):
            code, output = run(command, root)
            if code:
                raise RuntimeError(output)

        # Every selected case must pass in the same disposable baseline first.
        for _, _, _, _, test, _ in MUTATIONS:
            code, output = run(["ctest", "--test-dir", "build", "--output-on-failure",
                                "-R", "^" + test.replace(".", "\\.") + "$"], root)
            if code:
                raise RuntimeError("Baseline failed: " + output)

        for name, filename, old, new, test, assertion in MUTATIONS:
            path = root / filename
            original = path.read_text()
            if original.count(old) != 1:
                raise RuntimeError("Mutation no longer has one target: " + name)
            try:
                path.write_text(original.replace(old, new, 1))
                code, output = run(targets, root)
                if code:
                    raise RuntimeError("Mutation did not compile: " + name + "\n" + output)
                code, output = run(["ctest", "--test-dir", "build", "--output-on-failure",
                                    "-R", "^" + test.replace(".", "\\.") + "$"], root)
                detected = code != 0 and assertion in output
                results.append({"mutation": name, "test": test, "detected": detected,
                                "output": output})
                print(("DETECTED " if detected else "MISSED   ") + name + " -> " + test)
            finally:
                path.write_text(original)
            # Rebuild restored code so mutations never accumulate.
            code, output = run(targets, root)
            if code:
                raise RuntimeError(output)

    if args.output:
        args.output.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n")
    return 0 if all(item["detected"] for item in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
