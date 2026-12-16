from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .profile import PlatformProfile, PlatformProfileError


class TLSNotaryVerificationError(RuntimeError):
    pass


@dataclass
class TLSNotaryPresentation:
    raw: dict[str, Any]

    @staticmethod
    def from_file(path: str | Path) -> "TLSNotaryPresentation":
        with open(path, "r", encoding="utf-8") as f:
            return TLSNotaryPresentation(json.load(f))

    def write(self, path: str | Path) -> None:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.raw, f, indent=2, sort_keys=True)

    @property
    def server_name(self) -> str:
        return self.raw.get("server_name", "")

    @property
    def mode(self) -> str:
        return self.raw.get("mode", "fixture")

    @property
    def results(self) -> list[dict[str, Any]]:
        return self.raw.get("results", [])

    def revealed_value(self, path: str) -> Any:
        for r in self.results:
            params = r.get("params") or {}
            if params.get("path") == path or r.get("name") == path:
                return r.get("value")
        raise KeyError(f"no revealed TLSNotary value for path {path!r}")

    def result_map(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for r in self.results:
            params = r.get("params") or {}
            key = params.get("path") or r.get("name") or f"result_{len(out)}"
            out[key] = r.get("value")
        return out


def verify_tlsnotary_presentation(
    presentation: TLSNotaryPresentation,
    *,
    expected_server: str | None = None,
    expected_mode: str | None = None,
    external_verify_cmd: list[str] | None = None,
    allow_fixture: bool = False,
    platform_profile: PlatformProfile | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify or schema-check a TLSNotary presentation.

    Production integration should pass an upstream TLSNotary verifier command or
    API wrapper through ``external_verify_cmd``. The command is invoked with the
    presentation path appended. Fixture mode is deliberately only a schema and
    consistency check for offline tests.
    """
    if platform_profile is not None:
        try:
            platform_profile.validate_presentation_metadata(presentation.raw, now=now)
            platform_profile.validate_reveals(presentation.results)
        except PlatformProfileError as exc:
            raise TLSNotaryVerificationError(str(exc)) from exc

    if expected_server and presentation.server_name != expected_server:
        raise TLSNotaryVerificationError(f"server mismatch: expected {expected_server}, got {presentation.server_name}")
    if expected_mode and presentation.mode != expected_mode:
        raise TLSNotaryVerificationError(f"mode mismatch: expected {expected_mode}, got {presentation.mode}")

    if external_verify_cmd:
        # Write a temporary presentation and let a real TLSNotary verifier decide.
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tmp:
            json.dump(presentation.raw, tmp)
            tmp_path = tmp.name
        proc = subprocess.run([*external_verify_cmd, tmp_path], text=True, capture_output=True)
        if proc.returncode != 0:
            raise TLSNotaryVerificationError(proc.stderr or proc.stdout or "TLSNotary verification failed")
        return {"verified": True, "mode": presentation.mode, "verifier_output": proc.stdout}

    if not allow_fixture:
        raise TLSNotaryVerificationError(
            "no TLSNotary verifier configured. Pass external_verify_cmd or set allow_fixture=True for tests"
        )

    mandatory = ["server_name", "request_url", "mode", "notary_fingerprint", "results"]
    missing = [m for m in mandatory if m not in presentation.raw]
    if missing:
        raise TLSNotaryVerificationError(f"fixture presentation missing fields: {missing}")
    if not presentation.results:
        raise TLSNotaryVerificationError("fixture presentation has no revealed/committed results")
    return {
        "verified": "fixture-schema-only",
        "mode": presentation.mode,
        "server": presentation.server_name,
        "profile_id": platform_profile.profile_id if platform_profile else None,
    }
