from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path
from typing import Any

from .crypto import BuyerKeyPair, committee_keygen
from .profile import PlatformProfile
from .protocol import (
    BuyerRequest,
    RegistryState,
    ZkLoginAccountProofFixture,
    create_authorization,
    evaluate_predicate,
    onboard_from_tlsnotary,
    use_authorization,
)
from .tlsnotary_adapter import TLSNotaryPresentation


def _percentile(xs: list[float], p: float) -> float:
    if not xs:
        return 0.0
    xs = sorted(xs)
    k = (len(xs) - 1) * p
    lo = int(k)
    hi = min(lo + 1, len(xs) - 1)
    frac = k - lo
    return xs[lo] * (1 - frac) + xs[hi] * frac


def prepare_control(
    fixture: str,
    profile_path: str,
    mode: str,
    committee_n: int,
    committee_t: int,
    *,
    predicate: dict[str, Any] | None = None,
    selected_fields: list[str] | None = None,
    purpose: str = "benchmark",
) -> dict[str, Any]:
    """Load files and generate long-lived keys outside the measured phase.

    The returned context is reused across iterations. Only per-request work
    (onboarding, matching, grant, use) is timed by `run_once_prepared`.
    """
    pres = TLSNotaryPresentation.from_file(fixture)
    profile = PlatformProfile.from_file(profile_path)
    subject = pres.revealed_value(profile.account_binding_path)
    zklogin = ZkLoginAccountProofFixture.from_subject(
        subject, issuer=profile.oidc_issuer, audience=profile.oidc_audience
    )
    epoch = int(pres.raw["snapshot_epoch"])
    if selected_fields is None:
        selected_fields = [p for p in profile.allowed_reveal_paths if p != profile.account_binding_path][:2]
    predicate = predicate or {"type": "numeric_gt", "field": "profile.age", "threshold": 18}
    onboard_fields = list(dict.fromkeys([predicate["field"], *selected_fields]))
    buyer = BuyerKeyPair.generate()
    committee = committee_keygen(n=committee_n, threshold=committee_t)
    req = BuyerRequest(
        request_id=f"req_{profile.profile_id}_{mode}",
        predicate=predicate,
        purpose=purpose,
        mode=mode,
        price=100,
        expiry=epoch + 3600,
        buyer_public_key_b64=buyer.public_key_b64,
    )
    return {
        "presentation": pres,
        "profile": profile,
        "zklogin": zklogin,
        "epoch": epoch,
        "buyer": buyer,
        "committee": committee,
        "request": req,
        "selected_fields": list(selected_fields),
        "onboard_fields": onboard_fields,
        "mode": mode,
    }


def run_once_prepared(ctx: dict[str, Any]) -> dict[str, Any]:
    """Measure one request against a prepared context (no keygen/file I/O)."""
    t0 = time.perf_counter()
    pres: TLSNotaryPresentation = ctx["presentation"]
    profile: PlatformProfile = ctx["profile"]
    asset = onboard_from_tlsnotary(
        pres,
        ctx["zklogin"],
        ctx["onboard_fields"],
        allow_fixture=True,
        platform_profile=profile,
        now=ctx["epoch"],
    )
    t_onboard = time.perf_counter()

    registry = RegistryState()
    registry.register_asset(asset)
    req: BuyerRequest = ctx["request"]
    registry.post_request(req)
    match = evaluate_predicate(asset, req)
    if not match["ok"]:
        raise RuntimeError("benchmark predicate did not match")
    t_match = time.perf_counter()

    raw_fields = ctx["selected_fields"] if ctx["mode"] == "raw-field" else []
    auth = create_authorization(
        asset,
        req,
        ctx["buyer"],
        ctx["committee"].public_key,
        selected_fields=raw_fields,
        cap=1,
    )
    registry.grant(auth)
    t_grant = time.perf_counter()

    result = use_authorization(registry, auth.auth_id, ctx["buyer"], ctx["committee"], use_index=0)
    t_use = time.perf_counter()
    return {
        "profile": profile.profile_id,
        "mode": ctx["mode"],
        "committee_n": len(ctx["committee"].shares),
        "committee_t": ctx["committee"].threshold,
        "released_field_count": len(result.get("released", {})),
        "timings_ms": {
            "onboard_fixture_parse_commit_encrypt": (t_onboard - t0) * 1000,
            "local_match": (t_match - t_onboard) * 1000,
            "grant_and_threshold_capsules": (t_grant - t_match) * 1000,
            "use_threshold_release_and_decrypt": (t_use - t_grant) * 1000,
            "total": (t_use - t0) * 1000,
        },
    }


def run_once(
    fixture: str,
    profile_path: str,
    mode: str,
    committee_n: int,
    committee_t: int,
    *,
    predicate: dict[str, Any] | None = None,
    selected_fields: list[str] | None = None,
    purpose: str = "benchmark",
) -> dict[str, Any]:
    """Legacy entry point: prepares once, then measures one request.

    Setup is included in this call's wall time for backward compatibility.
    Benchmark adapters should call `prepare_control` + `run_once_prepared`.
    """
    ctx = prepare_control(
        fixture,
        profile_path,
        mode,
        committee_n,
        committee_t,
        predicate=predicate,
        selected_fields=selected_fields,
        purpose=purpose,
    )
    return run_once_prepared(ctx)


def summarize(samples: list[dict[str, Any]]) -> dict[str, Any]:
    phases = list(samples[0]["timings_ms"].keys())
    summary: dict[str, Any] = {
        "samples": len(samples),
        "profile": samples[0]["profile"],
        "mode": samples[0]["mode"],
        "committee_n": samples[0]["committee_n"],
        "committee_t": samples[0]["committee_t"],
        "released_field_count": samples[0]["released_field_count"],
        "phases_ms": {},
        "notes": [
            "Fixture-mode TLSNotary path: excludes live MPC-TLS/notary latency.",
            "This control-path timing excludes the separately measured Groth16 backend.",
            "Threshold group is a prototype finite-field harness, not production crypto.",
        ],
    }
    for ph in phases:
        vals = [s["timings_ms"][ph] for s in samples]
        summary["phases_ms"][ph] = {
            "mean": round(statistics.mean(vals), 3),
            "median": round(statistics.median(vals), 3),
            "p95": round(_percentile(vals, 0.95), 3),
            "min": round(min(vals), 3),
            "max": round(max(vals), 3),
        }
    return summary


def main() -> None:
    ap = argparse.ArgumentParser(description="Benchmark the PrivABAC TLSNotary prototype fixture path")
    ap.add_argument("--fixture", default="fixtures/facebook_tlsnotary_presentation.json")
    ap.add_argument("--profile", default="profiles/facebook_demo_profile.json")
    ap.add_argument("--mode", choices=["raw-field", "predicate-only"], default="raw-field")
    ap.add_argument("--iterations", type=int, default=25)
    ap.add_argument("--committee-n", type=int, default=4)
    ap.add_argument("--committee-t", type=int, default=3)
    ap.add_argument("--out", default="benchmarks/latest_benchmark.json")
    args = ap.parse_args()

    ctx = prepare_control(
        args.fixture,
        args.profile,
        args.mode,
        args.committee_n,
        args.committee_t,
    )
    samples = [run_once_prepared(ctx) for _ in range(args.iterations)]
    result = {"summary": summarize(samples), "samples": samples}
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result["summary"], indent=2))


if __name__ == "__main__":
    main()
