#!/usr/bin/env python3
"""Run C_onb in Circom and check its outputs against the reference Poseidon.

Also writes `chain_input.json`, the witness that the arkworks C_grant chaining
test consumes.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "circom_parity"))

from poseidon_ref import Poseidon  # noqa: E402

P = Poseidon()
CIRCOM = sys.argv[1]
SNARKJS = sys.argv[2]

FIELDS = [
    (11, 48000, 111),
    (12, 202401, 222),
    (13, 3, 333),
]
ACCOUNT = 987654321
CID_HI = 12345678901234567890
CID_LO = 9876543210987654321
EPOCH = 1893456000
PROFILE = 424242


def expected():
    leaves = [P.leaf_for(f, v, s) for (f, v, s) in FIELDS]
    root = P.merkle_root(leaves)
    cid_bind = P.h(P.EXTERNAL_DIGEST, [CID_HI, CID_LO])
    cm = P.h(P.CONTENT_BINDING, [root, cid_bind, EPOCH, PROFILE])
    return leaves, root, cm


def main() -> int:
    n = len(FIELDS)
    inp = {
        "acmAcct": str(ACCOUNT),
        "acmTls": str(ACCOUNT),
        "fieldId": [str(f) for f, _, _ in FIELDS],
        "value": [str(v) for _, v, _ in FIELDS],
        "salt": [str(s) for _, _, s in FIELDS],
        "cidHi": str(CID_HI),
        "cidLo": str(CID_LO),
        "epoch": str(EPOCH),
        "profileHash": str(PROFILE),
    }
    (HERE / "build").mkdir(exist_ok=True)
    json.dump(inp, open(HERE / "build" / "input.json", "w"))

    base = HERE / "build" / f"test_onb{n}"
    subprocess.run(
        ["node", f"{base}_js/generate_witness.js", f"{base}_js/test_onb{n}.wasm",
         str(HERE / "build" / "input.json"), str(HERE / "build" / "w.wtns")],
        check=True,
    )
    subprocess.run(
        [SNARKJS, "wtns", "export", "json", str(HERE / "build" / "w.wtns"),
         str(HERE / "build" / "w.json")],
        check=True, capture_output=True,
    )
    w = [int(x) for x in json.load(open(HERE / "build" / "w.json"))]
    acm, root, cm = w[1], w[2], w[3]

    leaves, want_root, want_cm = expected()
    ok = True
    checks = [
        ("acm passthrough", acm, ACCOUNT),
        ("field root", root, want_root),
        ("asset commitment", cm, want_cm),
    ]
    for label, got, want in checks:
        good = got == want
        ok &= good
        print(f"  {label:20s} {'OK' if good else 'MISMATCH'}"
              + ("" if good else f"\n    got  {got}\n    want {want}"))

    chain = {
        "root": str(want_root),
        "cm": str(want_cm),
        "acm": str(ACCOUNT),
        "fields": [
            {"id": f, "value": v, "salt": s, "leaf": str(leaf)}
            for (f, v, s), leaf in zip(FIELDS, leaves)
        ],
        "leaves": [str(x) for x in leaves],
    }
    json.dump(chain, open(HERE / "chain_input.json", "w"), indent=2)
    print(f"  chain_input.json written (root {want_root})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
