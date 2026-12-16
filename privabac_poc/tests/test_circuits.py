import time

import pytest

from privabac_poc.crypto import BuyerKeyPair, b64d, b64e, canonical_json, commit, committee_keygen, merkle_root, sha256
from privabac_poc.circuits import (
    c_acct,
    c_tls,
    c_onb,
    c_match,
    c_grant,
    c_release_practical,
    c_use,
    c_revoke,
    c_audit,
    _release_root,
    _h,
)
from privabac_poc.profile import PlatformProfile
from privabac_poc.protocol import (
    BuyerRequest,
    RegistryState,
    ZkLoginAccountProofFixture,
    create_authorization,
    onboard_from_tlsnotary,
)
from privabac_poc.tlsnotary_adapter import TLSNotaryPresentation

FIXTURE = "fixtures/facebook_tlsnotary_presentation.json"
PROFILE = "profiles/facebook_demo_profile.json"


def _asset_and_profile():
    pres = TLSNotaryPresentation.from_file(FIXTURE)
    prof = PlatformProfile.from_file(PROFILE)
    zk = ZkLoginAccountProofFixture.from_subject(
        pres.revealed_value(prof.account_binding_path), issuer=prof.oidc_issuer, audience=prof.oidc_audience
    )
    fields = ["profile.age"]
    asset = onboard_from_tlsnotary(pres, zk, fields, allow_fixture=True, platform_profile=prof, now=int(pres.raw["snapshot_epoch"]))
    return pres, prof, zk, asset


def test_c_acct_accepts_and_rejects_nonce():
    pres, prof, zk, _ = _asset_and_profile()
    epoch = int(pres.raw["snapshot_epoch"])
    nullifier_salt = b"nullifier-salt-01"
    public = {
        "issuer": prof.oidc_issuer,
        "audience": prof.oidc_audience,
        "nonce_hash": _h("demo-nonce"),
        "epoch": epoch,
        "deployment_domain": "privabac-demo",
        "account_commitment": zk.account_commitment,
        "account_nullifier": _h({
            "domain": "PrivABAC.account.nullifier.v1",
            "subject": zk.subject,
            "issuer": prof.oidc_issuer,
            "deployment": "privabac-demo",
            "salt": b64e(nullifier_salt),
        }),
    }
    witness = {
        "issuer": prof.oidc_issuer,
        "audience": prof.oidc_audience,
        "subject": zk.subject,
        "nonce": "demo-nonce",
        "expiry": epoch + 100,
        "account_salt_b64": zk.salt_b64,
        "nullifier_salt_b64": b64e(nullifier_salt),
    }
    assert c_acct(public, witness).assert_ok().public_outputs["account_commitment"] == zk.account_commitment
    bad = dict(witness); bad["nonce"] = "wrong"
    assert not c_acct(public, bad).ok


def test_c_tls_and_c_onb_bind_account_and_manifest():
    pres, prof, zk, asset = _asset_and_profile()
    rec = asset.fields["profile.age"]
    values = pres.result_map()
    response_salt = b"response-salt-01"
    response_commitment, _ = commit(
        "privabac.tlsnotary.response",
        {"server": pres.server_name, "results": values, "epoch": pres.raw.get("snapshot_epoch")},
        response_salt,
    )
    public_tls = {
        "tls_statement_hash": _h(pres.raw),
        "response_commitment": response_commitment,
        "account_commitment": zk.account_commitment,
        "field_root": asset.field_root,
        "epoch": int(pres.raw["snapshot_epoch"]),
        "parser_version": prof.profile_id,
        "platform_profile_hash": _h(prof.__dict__),
    }
    witness_tls = {
        "presentation": pres.raw,
        "response_salt_b64": b64e(response_salt),
        "account_salt_b64": zk.salt_b64,
        "selected_fields": ["profile.age"],
        "field_salts_b64": {"profile.age": rec.commitment_salt_b64},
    }
    assert c_tls(public_tls, witness_tls, prof).assert_ok().public_outputs["field_root"] == asset.field_root
    manifest = asset.public_manifest()
    public_onb = {
        "account_commitment": asset.account_commitment,
        "field_root": asset.field_root,
        "cid": asset.cid,
        "manifest_digest": _h(manifest),
        "asset_id": asset.asset_id,
        "epoch": asset.snapshot_epoch,
    }
    assert c_onb(public_onb, {"manifest": manifest}).assert_ok().public_outputs["asset_id"] == asset.asset_id


def test_c_match_grant_release_use_revoke_audit():
    _, _, _, asset = _asset_and_profile()
    rec = asset.fields["profile.age"]
    buyer = BuyerKeyPair.generate()
    committee = committee_keygen(4, 3)
    req = BuyerRequest("req-circuits", {"type": "numeric_gt", "field": "profile.age", "threshold": 18}, "research", "raw-field", 100, 9999999999, buyer.public_key_b64)
    leaf = canonical_json({"name": "profile.age", "type": type(rec.value).__name__, "vcm": rec.value_commitment, "epoch": asset.snapshot_epoch})
    match_secret = "match-secret"
    public_match = {
        "request_id": req.request_id,
        "asset_id": asset.asset_id,
        "predicate": req.predicate,
        "epoch": asset.snapshot_epoch,
        "single_field_root": merkle_root([leaf]),
        "predicate_result": True,
        "match_nullifier": _h({"domain": "PrivABAC.match.nullifier.v1", "secret": match_secret, "request": req.request_id, "asset": asset.asset_id}),
    }
    witness_match = {"field_name": "profile.age", "field_value": rec.value, "field_salt_b64": rec.commitment_salt_b64, "match_secret": match_secret}
    assert c_match(public_match, witness_match).assert_ok().public_outputs["predicate_result"] is True

    auth = create_authorization(asset, req, buyer, committee.public_key, selected_fields=["profile.age"], cap=1)
    auth_dict = {
        "auth_id": auth.auth_id,
        "asset_id": auth.asset_id,
        "request_id": auth.request_id,
        "buyer_public_key_b64": auth.buyer_public_key_b64,
        "mode": auth.mode,
        "expiry": auth.expiry,
        "cap": auth.cap,
        "secret_commitment": auth.secret_commitment,
        "release_packages": auth.release_packages,
    }
    # The executable relation treats the buyer-opened auth secret as witness. In
    # the prototype it is not exposed, so we build a fresh consistent public/witness pair.
    auth_secret = b"A" * 32
    auth_dict["secret_commitment"] = sha256(auth_secret).hex()
    public_grant = {
        "auth_id": auth.auth_id,
        "asset_id": asset.asset_id,
        "request_id": req.request_id,
        "buyer_public_key_b64": buyer.public_key_b64,
        "mode": "raw-field",
        "cap": 1,
        "max_expiry": auth.expiry + 1,
        "secret_commitment": sha256(auth_secret).hex(),
        "release_root": _release_root(auth.release_packages),
        "approval_digest": _h({"wallet": "wallet-1", "auth": auth_dict, "policy": {"purpose": "research"}}),
    }
    assert c_grant(public_grant, {"authorization": auth_dict, "auth_secret_b64": b64e(auth_secret), "wallet_key_id": "wallet-1", "policy": {"purpose": "research"}}).assert_ok().ok

    pkg = auth.release_packages["profile.age"]
    capsule_hash = _h(pkg["capsule"])
    release_public = {
        "profile": "practical",
        "field": "profile.age",
        "epoch": asset.snapshot_epoch,
        "value_commitment": rec.value_commitment,
        "dek_commitment": rec.dek_commitment,
        "auth_id": auth.auth_id,
        "asset_id": asset.asset_id,
        "request_id": req.request_id,
        "ctx_b64": pkg["ctx_b64"],
        "buyer_envelope_hash": pkg["buyer_envelope_hash"],
        "capsule_hash": capsule_hash,
        "buyer_public_key_b64": buyer.public_key_b64,
        "committee_epoch": "epoch-1",
    }
    release_public["release_package_digest"] = _h({
        "ctx_b64": release_public["ctx_b64"],
        "buyer_envelope_hash": release_public["buyer_envelope_hash"],
        "capsule_hash": release_public["capsule_hash"],
        "buyer": release_public["buyer_public_key_b64"],
        "committee_epoch": release_public["committee_epoch"],
    })
    release_witness = {"field_value": rec.value, "field_salt_b64": rec.commitment_salt_b64, "dek_b64": rec.dek_b64, "dek_salt_b64": rec.dek_commitment_salt_b64}
    assert c_release_practical(release_public, release_witness).assert_ok().ok

    use_public = {
        "secret_commitment": sha256(auth_secret).hex(),
        "buyer_public_key_b64": buyer.public_key_b64,
        "mode": "raw-field",
        "use_index": 0,
        "now": int(time.time()),
        "use_nullifier": sha256(auth_secret + canonical_json({"auth_id": auth.auth_id, "i": 0})).hex(),
    }
    assert c_use(use_public, {"authorization": auth_dict, "auth_secret_b64": b64e(auth_secret)}).assert_ok().public_outputs["release_authorized"] is True

    obj = {"auth_id": auth.auth_id, "asset_id": asset.asset_id}
    revoke_public = {
        "object_hash": _h(obj),
        "old_status": "Active",
        "new_status": "Revoked",
        "old_version": 7,
        "new_version": 8,
        "revocation_authority_digest": _h({"wallet": "wallet-1", "object_hash": _h(obj), "new_version": 8, "nonce": "n-1"}),
    }
    assert c_revoke(revoke_public, {"object": obj, "wallet_key_id": "wallet-1", "revocation_nonce": "n-1"}).assert_ok().ok

    event = {"type": "Revoked", "object_hash": _h(obj), "version": 8}
    audit_public = {"prev_audit_root": "root0", "event_hash": _h(event), "event_index": 1}
    audit_public["new_audit_root"] = _h({"prev": "root0", "event_hash": _h(event), "index": 1})
    assert c_audit(audit_public, {"event": event}).assert_ok().public_outputs["new_audit_root"] == audit_public["new_audit_root"]


def test_c_release_rejects_wrong_dek_opening():
    _, _, _, asset = _asset_and_profile()
    rec = asset.fields["profile.age"]
    public = {
        "profile": "practical",
        "field": "profile.age",
        "epoch": asset.snapshot_epoch,
        "value_commitment": rec.value_commitment,
        "dek_commitment": rec.dek_commitment,
        "auth_id": "auth", "asset_id": asset.asset_id, "request_id": "req",
        "ctx_b64": b64e(canonical_json({"auth_id": "auth", "field": "profile.age", "asset": asset.asset_id, "request": "req"})),
        "buyer_envelope_hash": "h", "capsule_hash": "c", "buyer_public_key_b64": "b", "committee_epoch": "e",
    }
    public["release_package_digest"] = _h({"ctx_b64": public["ctx_b64"], "buyer_envelope_hash": "h", "capsule_hash": "c", "buyer": "b", "committee_epoch": "e"})
    bad = {"field_value": rec.value, "field_salt_b64": rec.commitment_salt_b64, "dek_b64": b64e(b"wrong"), "dek_salt_b64": rec.dek_commitment_salt_b64}
    assert not c_release_practical(public, bad).ok
