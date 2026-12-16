from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path
from typing import Any

from .crypto import (
    BuyerKeyPair,
    aead_decrypt,
    b64d,
    canonical_json,
    committee_keygen,
    hpke_like_open,
    sha256,
    threshold_decrypt,
)
from .ledger import MeteredRegistry
from .networked import CommitteeNetworkConfig, collect_threshold_shares
from .oidc_fixture import ControlledOIDCIssuer, zklogin_fixture_from_verified_jwt
from .profile import PlatformProfile
from .protocol import BuyerRequest, create_authorization, evaluate_predicate, onboard_from_tlsnotary
from .tlsnotary_adapter import TLSNotaryPresentation


def _percentile(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    k = (len(xs) - 1) * p
    lo = int(k)
    hi = min(lo + 1, len(xs) - 1)
    frac = k - lo
    return xs[lo] * (1 - frac) + xs[hi] * frac


def _default_values() -> dict[str, Any]:
    return {
        "statement.monthly_income": 185000,
        "statement.cashflow_volatility": 0.18,
        "statement.bank_name": "Demo Bank",
    }


def _build_controlled_presentation(
    subject: str,
    now: int,
    *,
    account_path: str = "account.fi_account_ref",
    values: dict[str, Any] | None = None,
    server_name: str = "fip.example.invalid",
    request_url: str = "https://fip.example.invalid/aa/demo/statement",
    notary_fingerprint: str = "fixture-notary-key-sha256:aa01",
) -> TLSNotaryPresentation:
    values = dict(values or _default_values())
    results = [
        {
            "type": "RECV",
            "part": "BODY",
            "action": "REVEAL",
            "name": account_path,
            "params": {"type": "json", "path": account_path},
            "value": subject,
        }
    ]
    for path in sorted(values):
        results.append(
            {
                "type": "RECV",
                "part": "BODY",
                "action": "REVEAL",
                "name": path,
                "params": {"type": "json", "path": path},
                "value": values[path],
            }
        )
    return TLSNotaryPresentation(
        {
            "schema": "privabac.tlsnotary.presentation.fixture.v1",
            "server_name": server_name,
            "request_url": request_url,
            "mode": "mpc-tls-fixture",
            "notary_fingerprint": notary_fingerprint,
            "snapshot_epoch": now,
            "results": results,
        }
    )


def prepare_controlled_slice(
    *,
    committee_n: int = 4,
    committee_t: int = 3,
    seed: int = 7,
    profile_path: str = "profiles/aa_income_demo_profile.json",
    predicate: dict[str, Any] | None = None,
    selected_fields: list[str] | None = None,
    purpose: str = "credit-underwriting",
    presentation_values: dict[str, Any] | None = None,
    simulate_network: bool = False,
) -> dict[str, Any]:
    """Generate keys, profile and fixtures outside the measured request phase.

    The returned context is reused across iterations. Token signing/verification,
    onboarding, matching, grant and threshold release remain measured.
    """
    now = int(time.time())
    profile = PlatformProfile.from_file(profile_path)
    issuer = ControlledOIDCIssuer.generate(profile.oidc_issuer, profile.oidc_audience)
    subject = "aa-fi-account-ref-alice-001"
    nonce = "vertical-slice-nonce"
    values = dict(presentation_values or _default_values())
    selected_fields = list(selected_fields or ["statement.bank_name"])
    for field in selected_fields:
        if field not in values:
            raise ValueError(f"selected field {field!r} not in controlled presentation values")
    predicate = predicate or {"type": "numeric_gt", "field": "statement.monthly_income", "threshold": 100000}
    onboard_fields = list(dict.fromkeys([predicate["field"], *selected_fields]))
    for field in onboard_fields:
        if field not in values:
            raise ValueError(f"onboard field {field!r} not in controlled presentation values")
    presentation = _build_controlled_presentation(
        subject,
        now,
        account_path=profile.account_binding_path,
        values=values,
        server_name=profile.tls_server_name,
        request_url=profile.request_url_prefixes[0] if profile.request_url_prefixes else f"https://{profile.tls_server_name}/",
        notary_fingerprint=profile.accepted_notary_fingerprints[0] if profile.accepted_notary_fingerprints else "fixture-notary-key-sha256:aa01",
    )
    buyer = BuyerKeyPair.generate()
    committee = committee_keygen(committee_n, committee_t)
    request = BuyerRequest(
        "controlled_income_raw_release",
        predicate,
        purpose,
        "raw-field",
        100,
        now + 3600,
        buyer.public_key_b64,
    )
    network_config = CommitteeNetworkConfig(
        base_latency_ms=0.0 if not simulate_network else 12.0,
        jitter_ms=0.0 if not simulate_network else 4.0,
        processing_ms=0.0 if not simulate_network else 1.0,
        seed=seed,
    )
    return {
        "profile": profile,
        "issuer": issuer,
        "subject": subject,
        "nonce": nonce,
        "now": now,
        "presentation": presentation,
        "values": values,
        "buyer": buyer,
        "committee": committee,
        "request": request,
        "selected_fields": selected_fields,
        "onboard_fields": onboard_fields,
        "network_config": network_config,
        "simulate_network": simulate_network,
    }


def run_controlled_slice_prepared(ctx: dict[str, Any]) -> dict[str, Any]:
    profile: PlatformProfile = ctx["profile"]
    issuer: ControlledOIDCIssuer = ctx["issuer"]
    subject = ctx["subject"]
    nonce = ctx["nonce"]
    now = ctx["now"]
    presentation: TLSNotaryPresentation = ctx["presentation"]
    buyer: BuyerKeyPair = ctx["buyer"]
    committee = ctx["committee"]
    request: BuyerRequest = ctx["request"]
    selected_fields: list[str] = ctx["selected_fields"]
    onboard_fields: list[str] = ctx["onboard_fields"]

    t0 = time.perf_counter()
    token = issuer.sign_id_token(subject, nonce, now=now)
    zklogin = zklogin_fixture_from_verified_jwt(
        token,
        issuer.public_key_pem,
        expected_issuer=profile.oidc_issuer,
        expected_audience=profile.oidc_audience,
        expected_nonce=nonce,
        now=now,
    )
    t_oidc = time.perf_counter()

    asset = onboard_from_tlsnotary(
        presentation,
        zklogin,
        onboard_fields,
        allow_fixture=True,
        platform_profile=profile,
        now=now,
    )
    t_onboard = time.perf_counter()

    ledger = MeteredRegistry()
    ledger.register_asset(asset)
    ledger.post_request(request)
    match = evaluate_predicate(asset, request)
    if not match["ok"]:
        raise RuntimeError("controlled predicate failed")
    t_match = time.perf_counter()

    auth = create_authorization(
        asset,
        request,
        buyer,
        committee.public_key,
        selected_fields=selected_fields,
        cap=1,
    )
    ledger.grant(auth)
    t_grant = time.perf_counter()

    # Buyer opens auth secret and derives the nullifier before reserve/finalize.
    auth_ctx = canonical_json(
        {
            "auth_id": auth.auth_id,
            "asset_id": auth.asset_id,
            "request_id": auth.request_id,
            "pkB": buyer.public_key_b64,
        }
    )
    auth_secret = hpke_like_open(buyer.private_key_b64, auth.secret_envelope, auth_ctx)
    nf = sha256(auth_secret + canonical_json({"auth_id": auth.auth_id, "i": 0})).hex()
    ledger.reserve_use(auth.auth_id, nf)

    released: dict[str, Any] = {}
    network_elapsed_ms = 0.0
    received_count = 0
    for field in selected_fields:
        pkg = auth.release_packages[field]
        capsule_ctx = b64d(pkg["ctx_b64"])
        network = collect_threshold_shares(
            pkg["capsule"], committee, capsule_ctx, ctx["network_config"]
        )
        if not network["threshold_met"]:
            raise RuntimeError("threshold quorum failed")
        network_elapsed_ms = max(network_elapsed_ms, float(network["elapsed_ms"]))
        received_count = max(received_count, int(network["received_count"]))
        buyer_env = threshold_decrypt(
            pkg["capsule"], network["shares"], committee.threshold, capsule_ctx,
            committee_vks={s.index: s.verification_key for s in committee.shares},
        )
        dek = hpke_like_open(buyer.private_key_b64, json.loads(buyer_env), capsule_ctx)
        rec = asset.fields[field]
        aad = canonical_json(
            {"name": field, "epoch": asset.snapshot_epoch, "server": asset.platform_domain}
        )
        released[field] = json.loads(aead_decrypt(dek, rec.ciphertext, aad))
    ledger.finalize_use(nf, received_count, committee.threshold)
    t_use = time.perf_counter()

    replay_rejected = False
    try:
        ledger.reserve_use(auth.auth_id, nf)
    except ValueError as exc:
        replay_rejected = "replay" in str(exc)
    if not replay_rejected:
        raise RuntimeError("controlled replay check did not reject the spent nullifier")

    ledger.revoke(auth.auth_id)
    revoked_rejected = False
    try:
        ledger.reserve_use(auth.auth_id, sha256(b"post-revocation-probe").hex())
    except ValueError as exc:
        revoked_rejected = "revoked" in str(exc)
    if not revoked_rejected:
        raise RuntimeError("controlled revocation check did not reject authorization use")

    return {
        "flow": "controlled_oidc_fixture_tlsnotary_committee",
        "profile": profile.profile_id,
        "predicate": request.predicate,
        "released": released,
        "committee": {
            "n": len(committee.shares),
            "threshold": committee.threshold,
            "network_elapsed_ms": round(network_elapsed_ms, 3),
            "received_shares": received_count,
            "simulated_network": bool(ctx["simulate_network"]),
        },
        "enforcement": {
            "replay_rejected": replay_rejected,
            "revoked_authorization_rejected": revoked_rejected,
            "audit_event_count": len(ledger.events),
        },
        "registry": ledger.summary(),
        "timings_ms": {
            "controlled_oidc_rs256_sign_verify": (t_oidc - t0) * 1000,
            "tlsnotary_fixture_verify_onboard_commit_encrypt": (t_onboard - t_oidc) * 1000,
            "match_and_request_registry": (t_match - t_onboard) * 1000,
            "grant_and_release_package": (t_grant - t_match) * 1000,
            "reserve_threshold_finalize_decrypt": (t_use - t_grant) * 1000,
            "total": (t_use - t0) * 1000,
        },
        "notes": [
            "Controlled vertical slice uses a real RS256 JWT signature path for the local OIDC fixture.",
            "TLSNotary remains fixture/schema mode here; replace with live MPC-TLS presentation for paper end-to-end results.",
            "Registry gas units are deterministic proxy units, not chain gas.",
            "Single-host run: network simulation is disabled unless explicitly requested.",
        ],
    }


def run_controlled_slice(
    *,
    committee_n: int = 4,
    committee_t: int = 3,
    seed: int = 7,
    profile_path: str = "profiles/aa_income_demo_profile.json",
    predicate: dict[str, Any] | None = None,
    selected_fields: list[str] | None = None,
    purpose: str = "credit-underwriting",
    presentation_values: dict[str, Any] | None = None,
    simulate_network: bool = False,
) -> dict[str, Any]:
    ctx = prepare_controlled_slice(
        committee_n=committee_n,
        committee_t=committee_t,
        seed=seed,
        profile_path=profile_path,
        predicate=predicate,
        selected_fields=selected_fields,
        purpose=purpose,
        presentation_values=presentation_values,
        simulate_network=simulate_network,
    )
    return run_controlled_slice_prepared(ctx)


def summarize(samples: list[dict[str, Any]]) -> dict[str, Any]:
    phases = list(samples[0]["timings_ms"].keys())
    return {
        "samples": len(samples),
        "flow": samples[0]["flow"],
        "committee": samples[0]["committee"],
        "registry_final_state_bytes": samples[-1]["registry"]["final_state_bytes"],
        "registry_total_proxy_gas_units": samples[-1]["registry"]["total_gas_units"],
        "phases_ms": {
            ph: {
                "mean": round(statistics.mean([s["timings_ms"][ph] for s in samples]), 3),
                "median": round(statistics.median([s["timings_ms"][ph] for s in samples]), 3),
                "p95": round(_percentile([s["timings_ms"][ph] for s in samples], 0.95), 3),
                "min": round(min(s["timings_ms"][ph] for s in samples), 3),
                "max": round(max(s["timings_ms"][ph] for s in samples), 3),
            }
            for ph in phases
        },
        "notes": samples[0]["notes"],
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Run controlled PrivABAC vertical-slice benchmark")
    ap.add_argument("--iterations", type=int, default=20)
    ap.add_argument("--committee-n", type=int, default=4)
    ap.add_argument("--committee-t", type=int, default=3)
    ap.add_argument("--out", default="benchmarks/controlled_vertical_slice_20.json")
    args = ap.parse_args()
    ctx = prepare_controlled_slice(
        committee_n=args.committee_n,
        committee_t=args.committee_t,
        seed=7,
    )
    samples = [run_controlled_slice_prepared(ctx) for _ in range(args.iterations)]
    result = {"summary": summarize(samples), "samples": samples}
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result["summary"], indent=2))


if __name__ == "__main__":
    main()
