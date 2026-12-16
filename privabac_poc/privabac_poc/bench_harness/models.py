from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Sample:
    """One measured execution of one design."""

    design: str
    workload: str
    iteration: int
    seed: int
    ok: bool
    phases_ms: dict[str, float] = field(default_factory=dict)
    metrics: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "design": self.design,
            "workload": self.workload,
            "iteration": self.iteration,
            "seed": self.seed,
            "ok": self.ok,
            "phases_ms": dict(self.phases_ms),
            "metrics": self.metrics,
            "error": self.error,
        }


class Adapter:
    """Contract every design adapter must satisfy."""

    name = "adapter"
    version = "1"

    def prepare(self, workload: dict[str, Any], config: dict[str, Any]) -> None:
        raise NotImplementedError

    def run_once(self, iteration: int, seed: int) -> Sample:
        raise NotImplementedError

    def metadata(self) -> dict[str, Any]:
        return {"name": self.name, "version": self.version}

    def close(self) -> None:
        return None
