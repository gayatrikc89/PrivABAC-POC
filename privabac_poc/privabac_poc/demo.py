from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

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


def main() -> None:
    parser = argparse.ArgumentParser(description="Run PrivABAC TLSNotary prototype flow")
    parser.add_argument("--fixture", default="fixtures/facebook_tlsnotary_presentation.json")
    parser.add_argument("--profile", default="profiles/facebook_demo_profile.json")
    parser.add_argument("--mode", choices=["predicate-only", "raw-field"], default="raw-field")
    parser.add_argument("--predicate-field", default=None, help="Override predicate field; defaults to profile.age or statement.monthly_income")
    parser.add_argument("--threshold", type=float, default=None, help="Override numeric_gt threshold")
    args = parser.parse_args()

    t0 = time.perf_counter()
    pres = TLSNotaryPresentation.from_file(args.fixture)
    profile = PlatformProfile.from_file(args.profile)
    subject = pres.revealed_value(profile.account_binding_path)
    zklogin = ZkLoginAccountProofFixture.from_subject(subject, issuer=profile.oidc_issuer, audience=profile.oidc_audience)
    selected_fields = [p for p in profile.allowed_reveal_paths if p != profile.account_binding_path]
    asset = onboard_from_tlsnotary(
        pres,
        zklogin,
        selected_fields,
        allow_fixture=True,
        platform_profile=profile,
        now=int(pres.raw["snapshot_epoch"]),
    )
    t_onboard = time.perf_counter()

    registry = RegistryState()
    registry.register_asset(asset)
    buyer = BuyerKeyPair.generate()
    default_field = "statement.monthly_income" if "statement.monthly_income" in asset.fields else "profile.age"
    pred_field = args.predicate_field or default_field
    threshold = args.threshold if args.threshold is not None else (100000 if pred_field == "statement.monthly_income" else 18)
    req = BuyerRequest(
        request_id="req_predicate_demo",
        predicate={"type": "numeric_gt", "field": pred_field, "threshold": threshold},
        purpose="research-consented-demographic-filter",
        mode=args.mode,
        price=100,
        expiry=int(time.time()) + 3600,
        buyer_public_key_b64=buyer.public_key_b64,
    )
    registry.post_request(req)
    match = evaluate_predicate(asset, req)
    if not match["ok"]:
        raise SystemExit("predicate did not match")
    t_match = time.perf_counter()

    committee = committee_keygen(n=4, threshold=3)
    raw_release_fields = [f for f in selected_fields if f != pred_field][:2]
    auth = create_authorization(asset, req, buyer, committee.public_key, selected_fields=raw_release_fields, cap=1)
    registry.grant(auth)
    t_grant = time.perf_counter()

    result = use_authorization(registry, auth.auth_id, buyer, committee, use_index=0)
    t_use = time.perf_counter()

    print(json.dumps({
        "platform_profile": profile.profile_id,
        "asset_manifest": asset.public_manifest(),
        "match": match,
        "authorization_id": auth.auth_id,
        "use_result": result,
        "timings_ms": {
            "onboard_fixture_parse_commit_encrypt": round((t_onboard - t0) * 1000, 3),
            "local_match": round((t_match - t_onboard) * 1000, 3),
            "grant_and_threshold_capsules": round((t_grant - t_match) * 1000, 3),
            "use_threshold_release_and_decrypt": round((t_use - t_grant) * 1000, 3),
            "total": round((t_use - t0) * 1000, 3),
        },
        "notes": [
            "Fixture mode schema-checks TLSNotary output; use external_verify_cmd for production verification.",
            "This legacy control-path demo emits a digest receipt; the Rust demo separately proves the practical relation with Groth16.",
            "Threshold ElGamal group is a prototype harness, not production audited crypto.",
        ],
    }, indent=2))


if __name__ == "__main__":
    main()
