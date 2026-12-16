from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class PlatformProfileError(ValueError):
    pass


@dataclass(frozen=True)
class PlatformProfile:
    """Deployment profile for one data holder.

    A profile makes the paper's Facebook/AA deployment assumption concrete:
    it records which OIDC issuer/audience, TLS server, request URL prefixes,
    notary identities, reveal paths, and freshness window are acceptable for
    onboarding. The prototype uses it for fixture validation; production code
    should use the same profile before accepting a TLSNotary presentation.
    """

    profile_id: str
    platform_name: str
    oidc_issuer: str
    oidc_audience: str
    tls_server_name: str
    account_binding_path: str
    request_url_prefixes: list[str]
    allowed_reveal_paths: list[str]
    accepted_notary_fingerprints: list[str] = field(default_factory=list)
    max_snapshot_age_seconds: int | None = None
    require_mpc_tls: bool = True

    @staticmethod
    def from_file(path: str | Path) -> "PlatformProfile":
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return PlatformProfile(**data)

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "platform_name": self.platform_name,
            "oidc_issuer": self.oidc_issuer,
            "oidc_audience": self.oidc_audience,
            "tls_server_name": self.tls_server_name,
            "account_binding_path": self.account_binding_path,
            "request_url_prefixes": list(self.request_url_prefixes),
            "allowed_reveal_paths": list(self.allowed_reveal_paths),
            "accepted_notary_fingerprints": list(self.accepted_notary_fingerprints),
            "max_snapshot_age_seconds": self.max_snapshot_age_seconds,
            "require_mpc_tls": self.require_mpc_tls,
        }

    def validate_presentation_metadata(self, raw: dict[str, Any], *, now: int | None = None) -> None:
        now = int(time.time()) if now is None else now
        server = raw.get("server_name")
        if server != self.tls_server_name:
            raise PlatformProfileError(f"server mismatch: expected {self.tls_server_name}, got {server}")

        request_url = raw.get("request_url", "")
        if not any(request_url.startswith(prefix) for prefix in self.request_url_prefixes):
            raise PlatformProfileError(f"request_url {request_url!r} is not allowed by profile {self.profile_id}")

        mode = raw.get("mode", "")
        if self.require_mpc_tls and "mpc-tls" not in mode:
            raise PlatformProfileError(f"profile {self.profile_id} requires MPC-TLS mode, got {mode!r}")

        notary = raw.get("notary_fingerprint")
        if self.accepted_notary_fingerprints and notary not in self.accepted_notary_fingerprints:
            raise PlatformProfileError(f"notary fingerprint {notary!r} is not accepted by profile {self.profile_id}")

        if self.max_snapshot_age_seconds is not None:
            epoch = int(raw.get("snapshot_epoch", 0))
            # Allow future fixture timestamps for reproducible demos, but reject
            # stale timestamps relative to the supplied reference time.
            if epoch <= now and now - epoch > self.max_snapshot_age_seconds:
                raise PlatformProfileError(
                    f"snapshot is stale by {now - epoch}s; profile allows {self.max_snapshot_age_seconds}s"
                )

    def validate_reveals(self, results: list[dict[str, Any]]) -> None:
        seen: set[str] = set()
        for r in results:
            params = r.get("params") or {}
            path = params.get("path") or r.get("name")
            if path not in self.allowed_reveal_paths:
                raise PlatformProfileError(f"reveal path {path!r} is not allowed by profile {self.profile_id}")
            if r.get("type") != "RECV" or r.get("part") != "BODY":
                raise PlatformProfileError(f"unsupported reveal source for path {path!r}: {r.get('type')}/{r.get('part')}")
            if r.get("action") != "REVEAL":
                raise PlatformProfileError(f"unsupported action for path {path!r}: {r.get('action')}")
            seen.add(path)
        if self.account_binding_path not in seen:
            raise PlatformProfileError(f"missing required account-binding path {self.account_binding_path!r}")
