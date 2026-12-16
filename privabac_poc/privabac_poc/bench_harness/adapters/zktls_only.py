from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from ...crypto import canonical_json, commit, merkle_root
from ...profile import PlatformProfile
from ...tlsnotary_adapter import TLSNotaryPresentation, verify_tlsnotary_presentation
from ..models import Adapter, Sample

REPO_ROOT = Path(__file__).resolve().parents[4]
POC_ROOT = REPO_ROOT / "privabac_poc"


def _resolve(path: str) -> str:
    p = Path(path)
    return str(p if p.is_absolute() else POC_ROOT / p)


class FixtureCommitOnlyAdapter(Adapter):
    """TLSNotary provenance-only baseline.

    It verifies the presentation and extracts/commits selected fields, but it
    creates no buyer-bound authorization, no registry state and no threshold
    release. This isolates the cost of provenance from the authorization layer.
    """

    name = "fixture_commit_only"
    version = "2"

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config = config or {}
        self.workload: dict[str, Any] = {}
        self.fixture = ""
        self.profile = ""
        self.fields: list[str] = []

    def prepare(self, workload: dict[str, Any], config: dict[str, Any]) -> None:
        self.workload = workload
        self.fixture = _resolve(workload["fixture"])
        self.profile = _resolve(workload["profile"])
        self.fields = list(config.get("fields", workload.get("selected_fields", [])))
        if not self.fields:
            prof = PlatformProfile.from_file(self.profile)
            self.fields = [p for p in prof.allowed_reveal_paths if p != prof.account_binding_path]
        for path in (self.fixture, self.profile):
            if not Path(path).is_file():
                raise FileNotFoundError(path)

    def run_once(self, iteration: int, seed: int) -> Sample:
        presentation = TLSNotaryPresentation.from_file(self.fixture)
        profile = PlatformProfile.from_file(self.profile)
        t0 = time.perf_counter_ns()
        result = verify_tlsnotary_presentation(
            presentation,
            expected_server=profile.tls_server_name,
            allow_fixture=True,
            platform_profile=profile,
            now=int(presentation.raw.get("snapshot_epoch", 0)),
        )
        t_verify = time.perf_counter_ns()
        values = presentation.result_map()
        epoch = int(presentation.raw.get("snapshot_epoch", 0))
        leaves = []
        for name in self.fields:
            if name not in values:
                continue
            vcm, _ = commit("privabac.field.value", {"name": name, "value": values[name], "epoch": epoch})
            leaves.append(canonical_json({"name": name, "type": type(values[name]).__name__, "vcm": vcm, "epoch": epoch}))
        root = merkle_root(leaves)
        t_extract = time.perf_counter_ns()
        return Sample(
            design=self.name,
            workload=self.workload["name"],
            iteration=iteration,
            seed=seed,
            ok=True,
            phases_ms={
                "presentation_verify": (t_verify - t0) / 1e6,
                "extract_and_commit": (t_extract - t_verify) / 1e6,
                "total": (t_extract - t0) / 1e6,
            },
            metrics={
                "fields": len(leaves),
                "statement_bytes": len(canonical_json(presentation.raw)),
                "field_root": root,
                "verification_mode": result.get("mode", presentation.mode),
                "notes": [
                    "Fixture schema/commit only: zero cryptographic verification; NOT a zkTLS/TLSNotary baseline.",
                    "No buyer authorization, registry state or threshold release.",
                    "Fixture-mode TLSNotary presentation; live MPC-TLS is not measured.",
                ],
            },
        )

    def metadata(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "fixture": self.fixture,
            "profile": self.profile,
            "fields": self.fields,
        }
