from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from ..models import Adapter, Sample


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _eval_predicate(value: Any, predicate: dict[str, Any]) -> bool:
    kind = predicate["type"]
    if kind == "field_present":
        return value not in (None, "")
    if kind == "numeric_gt":
        return float(value) > float(predicate["threshold"])
    if kind == "numeric_ge":
        return float(value) >= float(predicate["threshold"])
    if kind == "set_contains":
        return predicate["member"] in value
    if kind == "eq":
        return value == predicate["value"]
    raise ValueError(f"unsupported predicate {kind!r}")


class ManagedABACAdapter(Adapter):
    """Centralized policy decision point baseline.

    This measures the cost of evaluating the same predicate over the same
    plaintext record in a managed ABAC service. It does not provide data
    provenance, buyer binding, ZK privacy, on-chain enforcement or revocation.
    """

    name = "managed_abac"
    version = "1"

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config = config or {}
        self.workload: dict[str, Any] = {}
        self.record: dict[str, Any] = {}
        self.predicate: dict[str, Any] = {}

    def prepare(self, workload: dict[str, Any], config: dict[str, Any]) -> None:
        self.workload = workload
        self.predicate = dict(workload.get("predicate", {"type": "numeric_gt", "field": "statement.monthly_income", "threshold": 100000}))
        self.record = dict(workload.get("record", {}))
        if not self.record:
            self.record = {
                "subject": {"account_age_days": 900, "accreditation": "retail"},
                "object": {
                    "statement.monthly_income": 185000,
                    "statement.cashflow_volatility": 0.18,
                    "statement.bank_name": "Demo Bank",
                },
                "environment": {"purpose": "credit-underwriting", "jurisdiction": "IN"},
            }

    def run_once(self, iteration: int, seed: int) -> Sample:
        field = self.predicate["field"]
        value = self.record.get("object", {}).get(field, self.record.get(field))
        t0 = time.perf_counter_ns()
        request_bytes = _canonical({"predicate": self.predicate, "record": self.record})
        t_parse = time.perf_counter_ns()
        ok = _eval_predicate(value, self.predicate)
        t_eval = time.perf_counter_ns()
        audit_entry = {"request": hashlib.sha256(request_bytes).hexdigest(), "result": ok, "iteration": iteration}
        audit_digest = _digest(audit_entry)
        t_audit = time.perf_counter_ns()
        return Sample(
            design=self.name,
            workload=self.workload["name"],
            iteration=iteration,
            seed=seed,
            ok=True,
            phases_ms={
                "canonicalize_request_and_record": (t_parse - t0) / 1e6,
                "policy_evaluation": (t_eval - t_parse) / 1e6,
                "audit_append": (t_audit - t_eval) / 1e6,
                "total": (t_audit - t0) / 1e6,
            },
            metrics={
                "fields": len(self.record.get("object", {})),
                "predicates_evaluated": 1,
                "predicate_result": ok,
                "audit_digest": audit_digest,
                "notes": [
                    "Centralized plaintext policy evaluation; no provenance, ZK or buyer binding.",
                    "One predicate evaluation per sample.",
                ],
            },
        )

    def metadata(self) -> dict[str, Any]:
        return {"name": self.name, "version": self.version, "predicate": self.predicate}
