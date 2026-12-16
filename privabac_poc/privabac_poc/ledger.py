from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .crypto import canonical_json
from .protocol import AssetPackage, Authorization, BuyerRequest, RegistryState


@dataclass
class LedgerEvent:
    name: str
    state_bytes: int
    gas_units: int
    notes: dict[str, Any] = field(default_factory=dict)


class MeteredRegistry:
    """A deterministic registry wrapper for state/gas-like measurements.

    The units are not chain gas. They are reproducible operation-cost units for
    comparing registry paths until Solidity/Move implementations exist.
    """

    def __init__(self) -> None:
        self.state = RegistryState()
        self.events: list[LedgerEvent] = []

    def _snapshot_bytes(self) -> int:
        serializable = {
            "assets": {k: v.public_manifest() for k, v in self.state.assets.items()},
            "requests": {k: vars(v) for k, v in self.state.requests.items()},
            "authorizations": {k: {kk: vv for kk, vv in vars(v).items() if kk != "release_packages"} for k, v in self.state.authorizations.items()},
            "revoked": sorted(self.state.revoked),
            "nullifiers": sorted(self.state.nullifiers),
        }
        return len(canonical_json(serializable))

    def _record(self, name: str, base: int, writes: int, reads: int, proof_verifications: int = 0, notes: dict[str, Any] | None = None) -> None:
        gas_units = base + 20000 * writes + 2100 * reads + 180000 * proof_verifications
        self.events.append(LedgerEvent(name, self._snapshot_bytes(), gas_units, notes or {}))

    def register_asset(self, asset: AssetPackage) -> None:
        self.state.register_asset(asset)
        self._record("register_asset", base=50000, writes=2, reads=1, proof_verifications=2, notes={"asset_id": asset.asset_id})

    def post_request(self, request: BuyerRequest) -> None:
        self.state.post_request(request)
        self._record("post_request", base=35000, writes=1, reads=0, notes={"request_id": request.request_id})

    def grant(self, auth: Authorization) -> None:
        self.state.grant(auth)
        self._record("grant_authorization", base=65000, writes=2, reads=2, proof_verifications=1, notes={"auth_id": auth.auth_id, "mode": auth.mode})

    def reserve_use(self, auth_id: str, nullifier: str) -> None:
        if auth_id in self.state.revoked:
            raise ValueError("authorization revoked")
        if nullifier in self.state.nullifiers:
            raise ValueError("nullifier replay")
        self._record("reserve_use", base=45000, writes=1, reads=3, proof_verifications=1, notes={"auth_id": auth_id})

    def finalize_use(self, nullifier: str, valid_shares: int, threshold: int) -> None:
        if valid_shares < threshold:
            raise ValueError("not enough valid shares")
        if nullifier in self.state.nullifiers:
            raise ValueError("nullifier replay")
        self.state.nullifiers.add(nullifier)
        self._record("finalize_use", base=55000, writes=2, reads=2, proof_verifications=valid_shares, notes={"valid_shares": valid_shares})

    def revoke(self, auth_id: str) -> None:
        self.state.revoke(auth_id)
        self._record("revoke", base=30000, writes=1, reads=1, proof_verifications=1, notes={"auth_id": auth_id})

    def summary(self) -> dict[str, Any]:
        return {
            "events": [vars(e) for e in self.events],
            "total_gas_units": sum(e.gas_units for e in self.events),
            "final_state_bytes": self.events[-1].state_bytes if self.events else 0,
            "notes": [
                "Gas units are deterministic proxy units, not Ethereum/Sui gas.",
                "State bytes are canonical JSON sizes of the prototype registry state.",
            ],
        }
