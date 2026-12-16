from __future__ import annotations

import os
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from ..models import Adapter, Sample

REPO_ROOT = Path(__file__).resolve().parents[4]
POC_ROOT = REPO_ROOT / "privabac_poc"


@contextmanager
def _chdir(path: Path):
    old = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(old)


def _resolve(path: str) -> str:
    p = Path(path)
    if p.is_absolute():
        return str(p)
    return str(POC_ROOT / p)


def _ms(start_ns: int, end_ns: int) -> float:
    return (end_ns - start_ns) / 1_000_000.0


class PrivABACControlAdapter(Adapter):
    """Existing fixture-backed control path (TLSNotary + local ABAC + threshold)."""

    name = "privabac_control"
    version = "1"

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config = config or {}
        self.workload: dict[str, Any] = {}
        self.fixture = ""
        self.profile = ""
        self.mode = "raw-field"
        self.committee_n = 4
        self.committee_t = 3
        self.ctx: dict[str, Any] | None = None

    def prepare(self, workload: dict[str, Any], config: dict[str, Any]) -> None:
        self.workload = workload
        self.fixture = _resolve(workload["fixture"])
        self.profile = _resolve(workload["profile"])
        self.mode = config.get("mode", workload.get("mode", "raw-field"))
        committee = workload.get("committee", {})
        self.committee_n = int(config.get("committee_n", committee.get("n", 4)))
        self.committee_t = int(config.get("committee_t", committee.get("t", 3)))
        for path in (self.fixture, self.profile):
            if not Path(path).is_file():
                raise FileNotFoundError(path)

        from privabac_poc.bench import prepare_control

        with _chdir(POC_ROOT):
            self.ctx = prepare_control(
                self.fixture,
                self.profile,
                self.mode,
                self.committee_n,
                self.committee_t,
                predicate=workload.get("predicate"),
                selected_fields=workload.get("selected_fields"),
                purpose=workload.get("purpose", "benchmark"),
            )

    def run_once(self, iteration: int, seed: int) -> Sample:
        from privabac_poc.bench import run_once_prepared

        if self.ctx is None:
            raise RuntimeError("prepare() must be called before run_once()")
        with _chdir(POC_ROOT):
            result = run_once_prepared(self.ctx)
        return Sample(
            design=self.name,
            workload=self.workload["name"],
            iteration=iteration,
            seed=seed,
            ok=True,
            phases_ms=dict(result["timings_ms"]),
            metrics={
                "committee_n": self.committee_n,
                "committee_t": self.committee_t,
                "released_field_count": result.get("released_field_count", 0),
                "mode": self.mode,
                "notes": [
                    "Fixture-mode TLSNotary; no live MPC-TLS.",
                    "Control path excludes Groth16 proving.",
                ],
            },
        )

    def metadata(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "fixture": self.fixture,
            "profile": self.profile,
            "mode": self.mode,
            "committee": {"n": self.committee_n, "t": self.committee_t},
        }


class PrivABACVerticalAdapter(Adapter):
    """Controlled AA/FIP vertical slice with RS256 OIDC and networked committee."""

    name = "privabac_vertical"
    version = "1"

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config = config or {}
        self.workload: dict[str, Any] = {}
        self.committee_n = 4
        self.committee_t = 3
        self.ctx: dict[str, Any] | None = None

    def prepare(self, workload: dict[str, Any], config: dict[str, Any]) -> None:
        self.workload = workload
        committee = workload.get("committee", {})
        self.committee_n = int(config.get("committee_n", committee.get("n", 4)))
        self.committee_t = int(config.get("committee_t", committee.get("t", 3)))
        profile_path = _resolve(workload["profile"])
        values = dict(workload.get("record", {}).get("object", {}))
        if not values:
            values = {
                "statement.monthly_income": 185000,
                "statement.cashflow_volatility": 0.18,
                "statement.bank_name": "Demo Bank",
            }
        from privabac_poc.vertical_slice import prepare_controlled_slice

        with _chdir(POC_ROOT):
            self.ctx = prepare_controlled_slice(
                committee_n=self.committee_n,
                committee_t=self.committee_t,
                seed=7,
                profile_path=profile_path,
                predicate=workload.get("predicate"),
                selected_fields=workload.get("selected_fields"),
                purpose=workload.get("purpose", "credit-underwriting"),
                presentation_values=values,
                simulate_network=bool(config.get("simulate_network", False)),
            )

    def run_once(self, iteration: int, seed: int) -> Sample:
        from privabac_poc.vertical_slice import run_controlled_slice_prepared

        if self.ctx is None:
            raise RuntimeError("prepare() must be called before run_once()")
        with _chdir(POC_ROOT):
            result = run_controlled_slice_prepared(self.ctx)
        return Sample(
            design=self.name,
            workload=self.workload["name"],
            iteration=iteration,
            seed=seed,
            ok=True,
            phases_ms=dict(result["timings_ms"]),
            metrics={
                "committee_n": self.committee_n,
                "committee_t": self.committee_t,
                "released_field_count": len(result.get("released", {})),
                "received_shares": result["committee"]["received_shares"],
                "registry_gas_units": result["registry"]["total_gas_units"],
                "registry_state_bytes": result["registry"]["final_state_bytes"],
                "notes": [
                    "Controlled OIDC issuer and fixture TLSNotary.",
                    "Registry gas units are proxy units, not chain gas.",
                    "Committee is local threads, not independent hosts.",
                ],
            },
        )

    def metadata(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "committee": {"n": self.committee_n, "t": self.committee_t},
        }
