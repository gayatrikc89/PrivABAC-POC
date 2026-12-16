#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from privabac_poc.vertical_slice import run_controlled_slice


def _load_rust_demo(binary: Path) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="privabac-groth16-demo-") as temp:
        output = Path(temp) / "rust-demo.json"
        subprocess.run(
            [str(binary), "demo", "--out", str(output)],
            cwd=ROOT / "snark",
            check=True,
            text=True,
        )
        return json.loads(output.read_text(encoding="utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the controlled AA/FIP flow and four Groth16 proofs"
    )
    parser.add_argument(
        "--snark-cli",
        type=Path,
        default=Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "snark" / "target")) / "release" / ("privabac-snark-cli.exe" if sys.platform == "win32" else "privabac-snark-cli"),
    )
    parser.add_argument("--out", type=Path, default=ROOT / "demo_groth16_output.json")
    parser.add_argument("--committee-n", type=int, default=4)
    parser.add_argument("--committee-t", type=int, default=3)
    args = parser.parse_args()

    binary = args.snark_cli.resolve()
    if not binary.is_file():
        raise SystemExit(
            f"missing release CLI at {binary}; run cargo build --release first"
        )

    controlled = run_controlled_slice(
        committee_n=args.committee_n,
        committee_t=args.committee_t,
    )
    rust = _load_rust_demo(binary)
    proofs = rust["proofs"]
    if len(proofs) != 4 or not all(item["verified"] for item in proofs):
        raise RuntimeError("not all four Groth16 proofs verified")

    document = {
        "schema": "privabac.controlled-groth16-demo.v1",
        "flow": "controlled-aa-fip-practical-profile",
        "control_path": controlled,
        "groth16": rust,
        "result": {
            "released_value": controlled["released"],
            "proofs_verified": [item["circuit"] for item in proofs],
            "replay_rejected": controlled["enforcement"]["replay_rejected"],
            "revocation_rejected": controlled["enforcement"][
                "revoked_authorization_rejected"
            ],
        },
        "scope": [
            "Controlled local RS256 OIDC issuer and verifier.",
            "Profile-constrained TLSNotary fixture, not live MPC-TLS.",
            "Real BN254 Groth16 proofs for C_match, C_grant, C_use, and practical C_release.",
            "Prototype local threshold release and deterministic registry harness.",
        ],
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(document["result"], indent=2))


if __name__ == "__main__":
    main()
