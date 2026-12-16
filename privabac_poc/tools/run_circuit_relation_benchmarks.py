#!/usr/bin/env python3
from __future__ import annotations

import json, statistics, time, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from privabac_poc.crypto import BuyerKeyPair, b64e, canonical_json, commit, committee_keygen, merkle_root, sha256
from privabac_poc.circuits import c_acct, c_tls, c_onb, c_match, c_grant, c_release_practical, c_use, c_revoke, c_audit, _h, _release_root
from privabac_poc.profile import PlatformProfile
from privabac_poc.protocol import BuyerRequest, ZkLoginAccountProofFixture, create_authorization, onboard_from_tlsnotary
from privabac_poc.tlsnotary_adapter import TLSNotaryPresentation

FIXTURE = Path("fixtures/facebook_tlsnotary_presentation.json")
PROFILE = Path("profiles/facebook_demo_profile.json")


def build_inputs():
    pres = TLSNotaryPresentation.from_file(FIXTURE)
    prof = PlatformProfile.from_file(PROFILE)
    zk = ZkLoginAccountProofFixture.from_subject(pres.revealed_value(prof.account_binding_path), issuer=prof.oidc_issuer, audience=prof.oidc_audience)
    asset = onboard_from_tlsnotary(pres, zk, ["profile.age"], allow_fixture=True, platform_profile=prof, now=int(pres.raw["snapshot_epoch"]))
    rec = asset.fields["profile.age"]
    epoch = int(pres.raw["snapshot_epoch"])
    nullifier_salt = b"nullifier-salt-01"
    acct_public = {"issuer": prof.oidc_issuer, "audience": prof.oidc_audience, "nonce_hash": _h("demo-nonce"), "epoch": epoch, "deployment_domain": "privabac-demo", "account_commitment": zk.account_commitment, "account_nullifier": _h({"domain":"PrivABAC.account.nullifier.v1", "subject": zk.subject, "issuer": prof.oidc_issuer, "deployment": "privabac-demo", "salt": b64e(nullifier_salt)})}
    acct_witness = {"issuer": prof.oidc_issuer, "audience": prof.oidc_audience, "subject": zk.subject, "nonce": "demo-nonce", "expiry": epoch + 100, "account_salt_b64": zk.salt_b64, "nullifier_salt_b64": b64e(nullifier_salt)}
    values = pres.result_map(); response_salt = b"response-salt-01"
    response_commitment, _ = commit("privabac.tlsnotary.response", {"server": pres.server_name, "results": values, "epoch": pres.raw.get("snapshot_epoch")}, response_salt)
    tls_public = {"tls_statement_hash": _h(pres.raw), "response_commitment": response_commitment, "account_commitment": zk.account_commitment, "field_root": asset.field_root, "epoch": epoch, "parser_version": prof.profile_id, "platform_profile_hash": _h(prof.to_dict())}
    tls_witness = {"presentation": pres.raw, "response_salt_b64": b64e(response_salt), "account_salt_b64": zk.salt_b64, "selected_fields": ["profile.age"], "field_salts_b64": {"profile.age": rec.commitment_salt_b64}}
    manifest = asset.public_manifest()
    onb_public = {"account_commitment": asset.account_commitment, "field_root": asset.field_root, "cid": asset.cid, "manifest_digest": _h(manifest), "asset_id": asset.asset_id, "epoch": asset.snapshot_epoch}
    onb_witness = {"manifest": manifest}
    buyer = BuyerKeyPair.generate(); committee = committee_keygen(4, 3)
    req = BuyerRequest("req-circuits", {"type":"numeric_gt", "field":"profile.age", "threshold":18}, "research", "raw-field", 100, 9999999999, buyer.public_key_b64)
    leaf = canonical_json({"name":"profile.age", "type": type(rec.value).__name__, "vcm": rec.value_commitment, "epoch": asset.snapshot_epoch})
    match_secret="match-secret"
    match_public = {"request_id": req.request_id, "asset_id": asset.asset_id, "predicate": req.predicate, "epoch": asset.snapshot_epoch, "single_field_root": merkle_root([leaf]), "predicate_result": True, "match_nullifier": _h({"domain":"PrivABAC.match.nullifier.v1", "secret": match_secret, "request": req.request_id, "asset": asset.asset_id})}
    match_witness = {"field_name":"profile.age", "field_value": rec.value, "field_salt_b64": rec.commitment_salt_b64, "match_secret": match_secret}
    auth = create_authorization(asset, req, buyer, committee.public_key, selected_fields=["profile.age"], cap=1)
    auth_secret = b"A" * 32
    auth_dict = {"auth_id": auth.auth_id, "asset_id": auth.asset_id, "request_id": auth.request_id, "buyer_public_key_b64": auth.buyer_public_key_b64, "mode": auth.mode, "expiry": auth.expiry, "cap": auth.cap, "secret_commitment": sha256(auth_secret).hex(), "release_packages": auth.release_packages}
    grant_public = {"auth_id": auth.auth_id, "asset_id": asset.asset_id, "request_id": req.request_id, "buyer_public_key_b64": buyer.public_key_b64, "mode":"raw-field", "cap":1, "max_expiry": auth.expiry+1, "secret_commitment": sha256(auth_secret).hex(), "release_root": _release_root(auth.release_packages), "approval_digest": _h({"wallet":"wallet-1", "auth":auth_dict, "policy":{"purpose":"research"}})}
    grant_witness = {"authorization": auth_dict, "auth_secret_b64": b64e(auth_secret), "wallet_key_id":"wallet-1", "policy":{"purpose":"research"}}
    pkg = auth.release_packages["profile.age"]
    release_public = {"profile":"practical", "field":"profile.age", "epoch": asset.snapshot_epoch, "value_commitment": rec.value_commitment, "dek_commitment": rec.dek_commitment, "auth_id": auth.auth_id, "asset_id": asset.asset_id, "request_id": req.request_id, "ctx_b64": pkg["ctx_b64"], "buyer_envelope_hash": pkg["buyer_envelope_hash"], "capsule_hash": _h(pkg["capsule"]), "buyer_public_key_b64": buyer.public_key_b64, "committee_epoch":"epoch-1"}
    release_public["release_package_digest"] = _h({"ctx_b64": release_public["ctx_b64"], "buyer_envelope_hash": release_public["buyer_envelope_hash"], "capsule_hash": release_public["capsule_hash"], "buyer": release_public["buyer_public_key_b64"], "committee_epoch": release_public["committee_epoch"]})
    release_witness = {"field_value": rec.value, "field_salt_b64": rec.commitment_salt_b64, "dek_b64": rec.dek_b64, "dek_salt_b64": rec.dek_commitment_salt_b64}
    use_public = {"secret_commitment": sha256(auth_secret).hex(), "buyer_public_key_b64": buyer.public_key_b64, "mode":"raw-field", "use_index":0, "now": int(time.time()), "use_nullifier": sha256(auth_secret + canonical_json({"auth_id": auth.auth_id, "i":0})).hex()}
    use_witness = {"authorization": auth_dict, "auth_secret_b64": b64e(auth_secret)}
    obj={"auth_id": auth.auth_id, "asset_id": asset.asset_id}
    revoke_public = {"object_hash": _h(obj), "old_status":"Active", "new_status":"Revoked", "old_version":7, "new_version":8, "revocation_authority_digest": _h({"wallet":"wallet-1", "object_hash":_h(obj), "new_version":8, "nonce":"n-1"})}
    revoke_witness={"object":obj, "wallet_key_id":"wallet-1", "revocation_nonce":"n-1"}
    event={"type":"Revoked", "object_hash":_h(obj), "version":8}
    audit_public={"prev_audit_root":"root0", "event_hash":_h(event), "event_index":1, "new_audit_root": _h({"prev":"root0", "event_hash":_h(event), "index":1})}
    audit_witness={"event":event}
    return [
        ("C_acct", lambda: c_acct(acct_public, acct_witness)),
        ("C_tls", lambda: c_tls(tls_public, tls_witness, prof)),
        ("C_onb", lambda: c_onb(onb_public, onb_witness)),
        ("C_match", lambda: c_match(match_public, match_witness)),
        ("C_grant", lambda: c_grant(grant_public, grant_witness)),
        ("C_release_practical", lambda: c_release_practical(release_public, release_witness)),
        ("C_use", lambda: c_use(use_public, use_witness)),
        ("C_revoke", lambda: c_revoke(revoke_public, revoke_witness)),
        ("C_audit", lambda: c_audit(audit_public, audit_witness)),
    ]


def summarize(xs):
    return {"count": len(xs), "mean_ms": sum(xs)/len(xs), "median_ms": statistics.median(xs), "p95_ms": sorted(xs)[int(0.95*(len(xs)-1))], "min_ms": min(xs), "max_ms": max(xs)}


def main():
    n = 50
    funcs = build_inputs()
    samples = {name: [] for name, _ in funcs}
    constraints = {}
    for _ in range(n):
        for name, fn in funcs:
            start = time.perf_counter_ns()
            res = fn().assert_ok()
            elapsed = (time.perf_counter_ns() - start) / 1_000_000
            samples[name].append(elapsed)
            constraints[name] = res.constraints_evaluated
    out = {"note":"Executable relation-check timings only; not ZK proving times.", "iterations":n, "relations": {name: {**summarize(vals), "constraints_evaluated_in_checker": constraints[name]} for name, vals in samples.items()}}
    out_path = Path("benchmarks/circuit_relation_checks_50.json")
    out_path.write_text(json.dumps(out, indent=2, sort_keys=True))
    print(json.dumps(out, indent=2, sort_keys=True))

if __name__ == "__main__":
    main()
