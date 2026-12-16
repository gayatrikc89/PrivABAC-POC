from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..models import Adapter, Sample


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


class ConsentLogAdapter(Adapter):
    """Signed append-only consent log baseline.

    Every appended event is signed and verified, and the log maintains a
    chained SHA-256 state root. The terms are visible to the log operator; the
    design has no zero-knowledge proof, buyer-bound release or private predicate
    matching.
    """

    name = "consent_log"
    version = "2"

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config = config or {}
        self.workload: dict[str, Any] = {}
        self.key: Ed25519PrivateKey | None = None
        self.public: Ed25519PublicKey | None = None
        self.record: dict[str, Any] = {}

    def prepare(self, workload: dict[str, Any], config: dict[str, Any]) -> None:
        self.workload = workload
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key()
        fields = list(workload.get("selected_fields") or ["statement.monthly_income"])
        self.record = {
            "asset": _digest({"asset": workload["name"], "fields": fields}),
            "buyer": _digest({"buyer": "buyer-001"}),
            "purpose": workload.get("purpose", "credit-underwriting"),
            "cap": 1,
            "expiry": 9_999_999_999,
            "fields": fields,
        }

    def _append(self, log: list[dict[str, Any]], state_root: str, event: dict[str, Any]) -> tuple[str, int]:
        assert self.key is not None and self.public is not None
        signed = dict(event)
        signed["prev_root"] = state_root
        signed["sig"] = self.key.sign(_canonical(signed)).hex()
        self.public.verify(bytes.fromhex(signed["sig"]), _canonical({k: v for k, v in signed.items() if k != "sig"}))
        new_root = hashlib.sha256(bytes.fromhex(state_root) + _canonical(signed)).hexdigest()
        signed["root"] = new_root
        log.append(signed)
        return new_root, 1

    def run_once(self, iteration: int, seed: int) -> Sample:
        assert self.key is not None and self.public is not None
        log: list[dict[str, Any]] = []
        nullifiers: set[str] = set()
        revoked = False
        state_root = "0" * 64
        verifications = 0

        t0 = time.perf_counter_ns()
        state_root, n = self._append(
            log,
            state_root,
            {"type": "register", "asset": self.record["asset"], "fields": self.record["fields"], "seq": 0},
        )
        verifications += n
        t_register = time.perf_counter_ns()

        grant = {
            "type": "grant",
            "asset": self.record["asset"],
            "buyer": self.record["buyer"],
            "purpose": self.record["purpose"],
            "cap": self.record["cap"],
            "expiry": self.record["expiry"],
            "seq": 1,
        }
        state_root, n = self._append(log, state_root, grant)
        verifications += n
        t_grant = time.perf_counter_ns()

        # A verifier checks the grant signature before accepting a use.
        grant_entry = log[-1]
        self.public.verify(
            bytes.fromhex(grant_entry["sig"]),
            _canonical({k: v for k, v in grant_entry.items() if k not in ("sig", "root")}),
        )
        verifications += 1
        nullifier = _digest({"auth": grant_entry["sig"], "index": 0})
        if revoked:
            raise RuntimeError("revoked")
        if nullifier in nullifiers:
            raise RuntimeError("replay")
        nullifiers.add(nullifier)
        state_root, n = self._append(
            log,
            state_root,
            {"type": "use", "nullifier": nullifier, "fields": self.record["fields"], "seq": 2},
        )
        verifications += n
        t_use = time.perf_counter_ns()

        state_root, n = self._append(
            log,
            state_root,
            {"type": "revoke", "asset": self.record["asset"], "seq": 3},
        )
        verifications += n
        revoked = True
        t_revoke = time.perf_counter_ns()

        return Sample(
            design=self.name,
            workload=self.workload["name"],
            iteration=iteration,
            seed=seed,
            ok=True,
            phases_ms={
                "register_asset": (t_register - t0) / 1e6,
                "grant_sign": (t_grant - t_register) / 1e6,
                "use_verify_and_append": (t_use - t_grant) / 1e6,
                "revoke_sign": (t_revoke - t_use) / 1e6,
                "total": (t_revoke - t0) / 1e6,
            },
            metrics={
                "log_entries": len(log),
                "state_bytes": len(_canonical(log)),
                "state_root": state_root,
                "signature_bytes": 64,
                "signature_verifications": verifications,
                "revoked": revoked,
                "notes": [
                    "Signed append-only consent log with a chained SHA-256 state root.",
                    "Terms visible to the log operator; no ZK proof or buyer-bound release.",
                ],
            },
        )

    def metadata(self) -> dict[str, Any]:
        return {"name": self.name, "version": self.version, "signature": "Ed25519", "fields": self.record.get("fields")}
