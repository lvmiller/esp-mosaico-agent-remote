# SPDX-License-Identifier: Apache-2.0
"""Each invocation has a fresh address space, including all PSA key handles."""

import subprocess
import sys
import tempfile
from pathlib import Path


def run(mode, expected):
    result = subprocess.run([sys.argv[1], mode], cwd=root, capture_output=True, text=True, timeout=60)
    if (result.returncode, result.stdout.strip(), result.stderr) != (*expected, ""):
        raise RuntimeError(f"{mode}: {result.returncode}, {result.stdout!r}, {result.stderr!r}")


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    run("stage", (0, "staged"))
    files = {p: p.read_bytes() for p in root.iterdir()}
    selector = root / "active"
    banks = (root / "a", root / "b")
    selected = files[selector][0]
    active, abandoned = banks[selected], banks[selected ^ 1]
    receipt = root / "receipt"
    if set(files) != {active, abandoned, selector, receipt}:
        raise RuntimeError("Unexpected persistent files")
    for data in files.values():
        if any(s in data for s in (b"fixture-only:", b"account-fixture", b"192.0.2.1", b"public-fixture", b"private-fixture")):
            raise RuntimeError("Plaintext persisted")

    run("stage", (1, "exists"))
    run("verify", (0, "verified"))
    # A missing selector must not authorize initialization over a surviving bank.
    selector.unlink()
    run("stage", (1, "exists"))
    run("verify", (1, "wrong_password"))
    selector.write_bytes(files[selector])
    for path, failure in ((active, "unlock"), (abandoned, "receipt"), (receipt, "receipt")):
        corrupt = bytearray(files[path])
        corrupt[-1] ^= 1
        path.write_bytes(corrupt)
        run("verify", (1, failure))
        if path.read_bytes() != corrupt:
            raise RuntimeError("Failed verification modified the evidence")
        path.write_bytes(files[path])
    active.write_bytes(files[active][:-1])
    run("verify", (1, "unlock"))
    active.write_bytes(files[active])
    if files != {p: p.read_bytes() for p in root.iterdir()}:
        raise RuntimeError("Verification or duplicate create changed persistent state")
    print("Fresh processes: committed state, rotation, forget, interrupted selector, rejection and tamper passed")

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    run("vpn-create", (0, ""))
    run("vpn-resume", (0, ""))
    run("vpn-empty", (0, ""))
    print("Fresh processes: saved VPN identity resumed once; interrupted checkout requires reauthorization")
