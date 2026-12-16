import sys

import pytest

from privabac_poc.crypto import BuyerKeyPair, committee_keygen, make_decryption_share, threshold_decrypt
from privabac_poc.protocol import (
    BuyerRequest,
    RegistryState,
    ZkLoginAccountProofFixture,
    create_authorization,
    evaluate_predicate,
    onboard_from_tlsnotary,
    use_authorization,
)
from privabac_poc.tlsnotary_adapter import TLSNotaryPresentation

FIXTURE = "fixtures/facebook_tlsnotary_presentation.json"


def build_asset():
    p = TLSNotaryPresentation.from_file(FIXTURE)
    zk = ZkLoginAccountProofFixture.from_subject(p.revealed_value("account.app_scoped_subject"))
    return onboard_from_tlsnotary(p, zk, ["profile.name", "profile.age", "profile.city", "profile.friends"], allow_fixture=True)


def test_end_to_end_raw_field_release():
    asset = build_asset()
    registry = RegistryState()
    registry.register_asset(asset)
    buyer = BuyerKeyPair.generate()
    req = BuyerRequest("req1", {"type": "numeric_gt", "field": "profile.age", "threshold": 18}, "research", "raw-field", 100, 9999999999, buyer.public_key_b64)
    registry.post_request(req)
    assert evaluate_predicate(asset, req)["ok"] is True
    committee = committee_keygen(4, 3)
    auth = create_authorization(asset, req, buyer, committee.public_key, selected_fields=["profile.name", "profile.city"], cap=1)
    registry.grant(auth)
    result = use_authorization(registry, auth.auth_id, buyer, committee)
    assert result["released"] == {"profile.name": "Alice Example", "profile.city": "Mumbai"}


def test_replay_rejected():
    asset = build_asset()
    registry = RegistryState(); registry.register_asset(asset)
    buyer = BuyerKeyPair.generate(); committee = committee_keygen(3, 2)
    req = BuyerRequest("req2", {"type": "field_present", "field": "profile.name"}, "research", "raw-field", 100, 9999999999, buyer.public_key_b64)
    registry.post_request(req)
    auth = create_authorization(asset, req, buyer, committee.public_key, selected_fields=["profile.name"], cap=1)
    registry.grant(auth)
    use_authorization(registry, auth.auth_id, buyer, committee, 0)
    with pytest.raises(ValueError, match="nullifier replay|use cap"):
        use_authorization(registry, auth.auth_id, buyer, committee, 0)


def test_revocation_rejected():
    asset = build_asset()
    registry = RegistryState(); registry.register_asset(asset)
    buyer = BuyerKeyPair.generate(); committee = committee_keygen(3, 2)
    req = BuyerRequest("req3", {"type": "field_present", "field": "profile.name"}, "research", "raw-field", 100, 9999999999, buyer.public_key_b64)
    registry.post_request(req)
    auth = create_authorization(asset, req, buyer, committee.public_key, selected_fields=["profile.name"], cap=1)
    registry.grant(auth); registry.revoke(auth.auth_id)
    with pytest.raises(ValueError, match="revoked"):
        use_authorization(registry, auth.auth_id, buyer, committee, 0)


def test_same_account_binding_rejects_mismatch():
    p = TLSNotaryPresentation.from_file(FIXTURE)
    zk = ZkLoginAccountProofFixture.from_subject("different-facebook-subject")
    with pytest.raises(ValueError, match="differ"):
        onboard_from_tlsnotary(p, zk, ["profile.name"], allow_fixture=True)


def test_threshold_requires_quorum():
    asset = build_asset()
    buyer = BuyerKeyPair.generate(); committee = committee_keygen(3, 2)
    req = BuyerRequest("req4", {"type": "field_present", "field": "profile.name"}, "research", "raw-field", 100, 9999999999, buyer.public_key_b64)
    auth = create_authorization(asset, req, buyer, committee.public_key, selected_fields=["profile.name"], cap=1)
    pkg = auth.release_packages["profile.name"]
    ctx = __import__("base64").urlsafe_b64decode(pkg["ctx_b64"] + "=" * (-len(pkg["ctx_b64"]) % 4))
    one_share = [make_decryption_share(pkg["capsule"], committee.shares[0], ctx)]
    with pytest.raises(ValueError, match="not enough"):
        threshold_decrypt(pkg["capsule"], one_share, committee.threshold, ctx)

from copy import deepcopy
from privabac_poc.profile import PlatformProfile
from privabac_poc.tlsnotary_adapter import TLSNotaryVerificationError, verify_tlsnotary_presentation

PROFILE = "profiles/facebook_demo_profile.json"
AA_FIXTURE = "fixtures/aa_income_tlsnotary_presentation.json"
AA_PROFILE = "profiles/aa_income_demo_profile.json"


def build_asset_with_profile():
    p = TLSNotaryPresentation.from_file(FIXTURE)
    prof = PlatformProfile.from_file(PROFILE)
    zk = ZkLoginAccountProofFixture.from_subject(
        p.revealed_value(prof.account_binding_path), issuer=prof.oidc_issuer, audience=prof.oidc_audience
    )
    fields = [x for x in prof.allowed_reveal_paths if x != prof.account_binding_path]
    return onboard_from_tlsnotary(p, zk, fields, allow_fixture=True, platform_profile=prof, now=int(p.raw["snapshot_epoch"]))


def test_platform_profile_accepts_valid_fixture():
    asset = build_asset_with_profile()
    assert asset.platform_domain == "facebook.com"
    assert "profile.age" in asset.fields


def test_platform_profile_rejects_unapproved_reveal_path():
    p = TLSNotaryPresentation.from_file(FIXTURE)
    raw = deepcopy(p.raw)
    raw["results"].append({
        "type": "RECV",
        "part": "BODY",
        "action": "REVEAL",
        "name": "profile.email",
        "params": {"type": "json", "path": "profile.email"},
        "value": "alice@example.invalid",
    })
    prof = PlatformProfile.from_file(PROFILE)
    with pytest.raises(TLSNotaryVerificationError, match="not allowed"):
        verify_tlsnotary_presentation(TLSNotaryPresentation(raw), allow_fixture=True, platform_profile=prof, now=int(raw["snapshot_epoch"]))


def test_platform_profile_rejects_unaccepted_notary():
    p = TLSNotaryPresentation.from_file(FIXTURE)
    raw = deepcopy(p.raw)
    raw["notary_fingerprint"] = "unknown-notary"
    prof = PlatformProfile.from_file(PROFILE)
    with pytest.raises(TLSNotaryVerificationError, match="not accepted"):
        verify_tlsnotary_presentation(TLSNotaryPresentation(raw), allow_fixture=True, platform_profile=prof, now=int(raw["snapshot_epoch"]))


def test_platform_profile_rejects_stale_snapshot():
    p = TLSNotaryPresentation.from_file(FIXTURE)
    raw = deepcopy(p.raw)
    raw["snapshot_epoch"] = 1000
    prof = PlatformProfile.from_file(PROFILE)
    with pytest.raises(TLSNotaryVerificationError, match="stale"):
        verify_tlsnotary_presentation(TLSNotaryPresentation(raw), allow_fixture=True, platform_profile=prof, now=1000 + prof.max_snapshot_age_seconds + 1)


def test_external_verifier_hook_accepts_mock_command():
    p = TLSNotaryPresentation.from_file(FIXTURE)
    result = verify_tlsnotary_presentation(p, external_verify_cmd=[sys.executable, "tools/mock_tlsnotary_verify.py"])
    assert result["verified"] is True


def test_aa_income_predicate_profile_flow():
    p = TLSNotaryPresentation.from_file(AA_FIXTURE)
    prof = PlatformProfile.from_file(AA_PROFILE)
    zk = ZkLoginAccountProofFixture.from_subject(
        p.revealed_value(prof.account_binding_path), issuer=prof.oidc_issuer, audience=prof.oidc_audience
    )
    fields = [x for x in prof.allowed_reveal_paths if x != prof.account_binding_path]
    asset = onboard_from_tlsnotary(p, zk, fields, allow_fixture=True, platform_profile=prof, now=int(p.raw["snapshot_epoch"]))
    buyer = BuyerKeyPair.generate()
    req = BuyerRequest("aa_req", {"type": "numeric_gt", "field": "statement.monthly_income", "threshold": 100000}, "credit-underwriting", "predicate-only", 100, 9999999999, buyer.public_key_b64)
    assert evaluate_predicate(asset, req)["ok"] is True
