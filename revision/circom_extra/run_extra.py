#!/usr/bin/env python3
"""Generate witnesses for C_revoke / C_audit and check them against the
reference Poseidon implementation, including negative (must-fail) cases.

Usage: run_extra.py <circom> <snarkjs>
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
BUILD = HERE / "build"


def bits(value: int, width: int) -> list[int]:
    return [(value >> i) & 1 for i in range(width)]


def witness(name: str, inp: dict, snarkjs: str) -> list[int]:
    BUILD.mkdir(exist_ok=True)
    (BUILD / f"{name}_input.json").write_text(json.dumps(inp))
    base = BUILD / name
    subprocess.run(
        [
            "node",
            f"{base}_js/generate_witness.js",
            f"{base}_js/{name}.wasm",
            str(BUILD / f"{name}_input.json"),
            str(BUILD / f"{name}.wtns"),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [snarkjs, "wtns", "export", "json", str(BUILD / f"{name}.wtns"),
         str(BUILD / f"{name}_w.json")],
        check=True,
        capture_output=True,
    )
    return [int(x) for x in json.loads((BUILD / f"{name}_w.json").read_text())]


def expect_failure(name: str, inp: dict) -> bool:
    (BUILD / f"{name}_bad_input.json").write_text(json.dumps(inp))
    base = BUILD / name
    proc = subprocess.run(
        [
            "node",
            f"{base}_js/generate_witness.js",
            f"{base}_js/{name}.wasm",
            str(BUILD / f"{name}_bad_input.json"),
            str(BUILD / f"{name}_bad.wtns"),
        ],
        capture_output=True,
    )
    return proc.returncode != 0


def revoke_case(snarkjs: str) -> bool:
    wallet, object_type, object_id, salt = 777, 1, 0xABC, 9
    prior_version, nonce = 3, 555
    wa = P.h(7, [wallet])
    oc = P.h(20, [object_type, object_id, salt])
    want_new_version = prior_version + 1
    want_digest = P.h(21, [oc, prior_version, want_new_version, nonce])

    base = {
        "walletAuthorityCommitment": str(wa),
        "objectCommitment": str(oc),
        "priorVersion": prior_version,
        "priorStatus": 1,
        "newStatus": 2,
        "revocationNonce": nonce,
        "walletSecret": wallet,
        "objectType": object_type,
        "objectId": object_id,
        "objectSalt": salt,
    }
    w = witness("revoke", base, snarkjs)
    got_version, got_digest = w[1], w[2]
    ok = got_version == want_new_version and got_digest == want_digest
    print(f"  revoke outputs            {'OK' if ok else 'MISMATCH'}")

    bad = dict(base, priorStatus=2)
    failed = expect_failure("revoke", bad)
    print(f"  revoke active-only gate   {'OK (rejected)' if failed else 'BROKEN (accepted)'}")
    return ok and failed


def audit_case(snarkjs: str) -> bool:
    leaves = [P.h(1, [i, 100 + i, 7]) for i in range(5)]
    index = 5
    path = P.merkle_path(leaves, index)
    prev_root = P.merkle_root(leaves)

    event_type, object_digest, role = 3, 0xDEF, 2
    timestamp, payload, mask, salt = 111, 222, 0b101, 333
    event_hash = P.h(
        23, [event_type, object_digest, role, timestamp, payload, mask, salt]
    )
    receipt = P.h(22, [object_digest, role, 7, 444])
    want_digest = P.h(24, [prev_root, event_hash, index])

    # Expected new root: same path, leaf replaced by the event hash.
    layer = [event_hash]
    # Rebuild the root from the event leaf and the path using index bits.
    cur = event_hash
    for level, sibling in enumerate(path):
        cur = (
            P.h(3, [cur, sibling])
            if (index >> level) & 1 == 0
            else P.h(3, [sibling, cur])
        )
    want_root = cur

    base = {
        "prevRoot": str(prev_root),
        "eventHash": str(event_hash),
        "eventIndex": index,
        "eventType": event_type,
        "objectDigest": str(object_digest),
        "actorRole": role,
        "timestampCommitment": str(timestamp),
        "receiptCommitment": str(receipt),
        "payloadDigest": str(payload),
        "redactionMask": mask,
        "eventSalt": salt,
        "eventTypeInv": str(pow(event_type, -1, P.p)),
        "typeBits": bits(event_type, 4),
        "indexBits": bits(index, 8),
        "path": [str(x) for x in path],
        "prevLeaf": 0,
        "receiptObject": str(object_digest),
        "receiptRole": role,
        "receiptStateVersion": 7,
        "receiptSalt": 444,
    }
    w = witness("audit", base, snarkjs)
    got_root, got_digest = w[1], w[2]
    ok = got_root == want_root and got_digest == want_digest
    print(f"  audit outputs             {'OK' if ok else 'MISMATCH'}"
          + ("" if ok else f"\n    root got {got_root}\n    root want {want_root}"))

    bad = dict(base, receiptObject=str(object_digest + 1))
    failed = expect_failure("audit", bad)
    print(f"  audit receipt gate        {'OK (rejected)' if failed else 'BROKEN (accepted)'}")
    return ok and failed


def main() -> int:
    snarkjs = sys.argv[1]
    ok = revoke_case(snarkjs)
    ok &= audit_case(snarkjs)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
