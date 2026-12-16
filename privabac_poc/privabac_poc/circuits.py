from __future__ import annotations

"""Executable PrivABAC ZK-relation specifications.

This module is intentionally **not** a SNARK backend.  It is a deterministic
relation checker used to keep the paper's circuit statements executable: every
function below has explicit public inputs, private witnesses, outputs, and
constraint failures.  A Circom/Halo2/Noir implementation should preserve these
public/witness boundaries and replace the Python checks with arithmetic-circuit
constraints.
"""

from dataclasses import dataclass, field
import time
from typing import Any, Callable

from .crypto import b64d, b64e, canonical_json, commit, merkle_root, sha256
from .protocol import AssetPackage, Authorization, BuyerRequest, RegistryState
from .tlsnotary_adapter import TLSNotaryPresentation
from .profile import PlatformProfile


@dataclass
class CircuitResult:
    name: str
    ok: bool
    public_outputs: dict[str, Any] = field(default_factory=dict)
    constraints_evaluated: int = 0
    errors: list[str] = field(default_factory=list)

    def require(self, cond: bool, msg: str) -> None:
        self.constraints_evaluated += 1
        if not cond:
            self.ok = False
            self.errors.append(msg)

    def assert_ok(self) -> "CircuitResult":
        if not self.ok:
            raise ValueError(f"{self.name} failed: {'; '.join(self.errors)}")
        return self


def _h(obj: Any) -> str:
    return sha256(canonical_json(obj)).hex()


def _release_root(release_packages: dict[str, dict[str, Any]]) -> str:
    leaves = []
    for field_name in sorted(release_packages):
        pkg = release_packages[field_name]
        leaves.append(canonical_json({
            "field": field_name,
            "ctx_b64": pkg.get("ctx_b64"),
            "capsule_hash": _h(pkg.get("capsule", {})),
            "buyer_envelope_hash": pkg.get("buyer_envelope_hash"),
        }))
    return merkle_root(leaves)


def c_acct(public: dict[str, Any], witness: dict[str, Any]) -> CircuitResult:
    """C_acct: constrained OIDC/zkLogin account-possession relation.

    Public: issuer, audience, nonce_hash, epoch, account_commitment,
    account_nullifier, deployment_domain.
    Witness: subject, nonce, expiry, account salt, nullifier salt.
    """
    r = CircuitResult("C_acct", True)
    r.require(witness.get("issuer") == public.get("issuer"), "issuer mismatch")
    r.require(witness.get("audience") == public.get("audience"), "audience mismatch")
    r.require(_h(witness.get("nonce")) == public.get("nonce_hash"), "nonce hash mismatch")
    r.require(int(witness.get("expiry", 0)) >= int(public.get("epoch", 0)), "token expired")
    acm, _ = commit(
        "privabac.zklogin.account",
        {"issuer": witness.get("issuer"), "subject": witness.get("subject")},
        b64d(witness["account_salt_b64"]),
    )
    r.require(acm == public.get("account_commitment"), "account commitment mismatch")
    nacct = _h({
        "domain": "PrivABAC.account.nullifier.v1",
        "subject": witness.get("subject"),
        "issuer": witness.get("issuer"),
        "deployment": public.get("deployment_domain"),
        "salt": witness.get("nullifier_salt_b64"),
    })
    r.require(nacct == public.get("account_nullifier"), "account nullifier mismatch")
    r.public_outputs.update({"account_commitment": acm, "account_nullifier": nacct})
    return r


def c_tls(public: dict[str, Any], witness: dict[str, Any], profile: PlatformProfile) -> CircuitResult:
    """C_tls: external TLSNotary statement binding + parser relation.

    Public: tls_statement_hash, response_commitment, account_commitment,
    field_root, epoch, parser_version, platform_profile_hash.
    Witness: TLSNotary presentation and response commitment salt.
    """
    r = CircuitResult("C_tls", True)
    pres = TLSNotaryPresentation(witness["presentation"])
    values = pres.result_map()
    r.require(pres.server_name == profile.tls_server_name, "server mismatch")
    r.require(str(pres.raw.get("snapshot_epoch")) == str(public.get("epoch")), "epoch mismatch")
    r.require(public.get("parser_version") == profile.profile_id, "parser version mismatch")
    r.require(_h(pres.raw) == public.get("tls_statement_hash"), "TLSNotary statement hash mismatch")
    response_commit, _ = commit(
        "privabac.tlsnotary.response",
        {"server": pres.server_name, "results": values, "epoch": pres.raw.get("snapshot_epoch")},
        b64d(witness["response_salt_b64"]),
    )
    r.require(response_commit == public.get("response_commitment"), "response commitment mismatch")
    acct = values.get(profile.account_binding_path)
    acm, _ = commit(
        "privabac.zklogin.account",
        {"issuer": profile.oidc_issuer, "subject": acct},
        b64d(witness["account_salt_b64"]),
    )
    r.require(acm == public.get("account_commitment"), "same-account commitment mismatch")
    leaves = []
    for name in sorted(witness["selected_fields"]):
        r.require(name in values, f"selected field {name} missing")
        r.require(name in profile.allowed_reveal_paths, f"selected field {name} not profile-approved")
        vcm, _ = commit(
            "privabac.field.value",
            {"name": name, "value": values.get(name), "epoch": int(public["epoch"])},
            b64d(witness["field_salts_b64"][name]),
        )
        leaves.append(canonical_json({"name": name, "type": type(values.get(name)).__name__, "vcm": vcm, "epoch": int(public["epoch"])}))
    root = merkle_root(leaves)
    r.require(root == public.get("field_root"), "field root mismatch")
    r.public_outputs.update({"account_commitment": acm, "field_root": root, "epoch": public.get("epoch")})
    return r


def c_onb(public: dict[str, Any], witness: dict[str, Any]) -> CircuitResult:
    """C_onb: bind account, field root, manifest, and ciphertext package."""
    r = CircuitResult("C_onb", True)
    manifest = witness["manifest"]
    r.require(manifest.get("account_commitment") == public.get("account_commitment"), "manifest account mismatch")
    r.require(manifest.get("field_root") == public.get("field_root"), "manifest field root mismatch")
    r.require(manifest.get("cid") == public.get("cid"), "CID mismatch")
    r.require(_h(manifest) == public.get("manifest_digest"), "manifest digest mismatch")
    asset_id = sha256(canonical_json({
        "cid": public.get("cid"),
        "account_commitment": public.get("account_commitment"),
        "epoch": public.get("epoch"),
    })).hex()[:32]
    r.require(asset_id == public.get("asset_id"), "asset id mismatch")
    r.public_outputs.update({"asset_id": asset_id, "manifest_digest": public.get("manifest_digest")})
    return r


def _eval_predicate(value: Any, predicate: dict[str, Any]) -> bool:
    kind = predicate["type"]
    if kind == "field_present":
        return value not in (None, "")
    if kind == "numeric_gt":
        return float(value) > float(predicate["threshold"])
    if kind == "set_contains":
        return predicate["member"] in value
    if kind == "eq":
        return value == predicate["value"]
    raise ValueError(f"unsupported predicate {kind}")


def c_match(public: dict[str, Any], witness: dict[str, Any]) -> CircuitResult:
    """C_match: private predicate satisfaction over an included field."""
    r = CircuitResult("C_match", True)
    predicate = public["predicate"]
    field = predicate["field"]
    r.require(field == witness.get("field_name"), "predicate field mismatch")
    vcm, _ = commit(
        "privabac.field.value",
        {"name": field, "value": witness.get("field_value"), "epoch": public.get("epoch")},
        b64d(witness["field_salt_b64"]),
    )
    leaf = canonical_json({"name": field, "type": type(witness.get("field_value")).__name__, "vcm": vcm, "epoch": public.get("epoch")})
    # Single-leaf proof path for the current vertical-slice artifact.  A full
    # backend replaces this with Merkle path constraints.
    r.require(merkle_root([leaf]) == public.get("single_field_root"), "field inclusion root mismatch")
    ok = _eval_predicate(witness.get("field_value"), predicate)
    r.require(ok == bool(public.get("predicate_result", True)), "predicate result mismatch")
    nf = _h({"domain": "PrivABAC.match.nullifier.v1", "secret": witness.get("match_secret"), "request": public.get("request_id"), "asset": public.get("asset_id")})
    if public.get("match_nullifier") is not None:
        r.require(nf == public.get("match_nullifier"), "match nullifier mismatch")
    r.public_outputs.update({"predicate_result": ok, "match_nullifier": nf})
    return r


def c_grant(public: dict[str, Any], witness: dict[str, Any]) -> CircuitResult:
    """C_grant: wallet-created buyer-bound authorization relation."""
    r = CircuitResult("C_grant", True)
    auth = witness["authorization"]
    r.require(auth["auth_id"] == public.get("auth_id"), "auth id mismatch")
    r.require(auth["asset_id"] == public.get("asset_id"), "asset id mismatch")
    r.require(auth["request_id"] == public.get("request_id"), "request id mismatch")
    r.require(auth["buyer_public_key_b64"] == public.get("buyer_public_key_b64"), "buyer key mismatch")
    r.require(auth["mode"] == public.get("mode"), "mode mismatch")
    r.require(int(auth["cap"]) == int(public.get("cap")), "cap mismatch")
    r.require(int(auth["expiry"]) <= int(public.get("max_expiry")), "expiry exceeds policy")
    sac = sha256(b64d(witness["auth_secret_b64"])).hex()
    r.require(sac == public.get("secret_commitment"), "authorization secret commitment mismatch")
    rr = _release_root(auth.get("release_packages", {})) if auth.get("release_packages") else merkle_root([])
    r.require(rr == public.get("release_root"), "release root mismatch")
    approval_digest = _h({"wallet": witness.get("wallet_key_id"), "auth": auth, "policy": witness.get("policy")})
    r.require(approval_digest == public.get("approval_digest"), "approval digest mismatch")
    r.public_outputs.update({"authorization_hash": _h(auth), "release_root": rr})
    return r


def c_release_practical(public: dict[str, Any], witness: dict[str, Any]) -> CircuitResult:
    """C_release practical profile: bind field opening to release package.

    This relation deliberately does not prove HPKE or threshold encryption
    correctness.  It proves that the field opening and DEK opening correspond to
    the public commitments and that the opaque release package is bound to the
    buyer, authorization, field selector, and committee epoch.
    """
    r = CircuitResult("C_release_practical", True)
    r.require(public.get("profile") == "practical", "wrong release profile")
    field = public["field"]
    vcm, _ = commit(
        "privabac.field.value",
        {"name": field, "value": witness.get("field_value"), "epoch": public.get("epoch")},
        b64d(witness["field_salt_b64"]),
    )
    r.require(vcm == public.get("value_commitment"), "value commitment mismatch")
    kcm, _ = commit(
        "privabac.field.dek",
        {"name": field, "dek": witness.get("dek_b64")},
        b64d(witness["dek_salt_b64"]),
    )
    r.require(kcm == public.get("dek_commitment"), "DEK commitment mismatch")
    expected_ctx = b64e(canonical_json({
        "auth_id": public.get("auth_id"),
        "field": field,
        "asset": public.get("asset_id"),
        "request": public.get("request_id"),
    }))
    r.require(expected_ctx == public.get("ctx_b64"), "release context mismatch")
    package_digest = _h({
        "ctx_b64": public.get("ctx_b64"),
        "buyer_envelope_hash": public.get("buyer_envelope_hash"),
        "capsule_hash": public.get("capsule_hash"),
        "buyer": public.get("buyer_public_key_b64"),
        "committee_epoch": public.get("committee_epoch"),
    })
    r.require(package_digest == public.get("release_package_digest"), "release package digest mismatch")
    r.public_outputs.update({"release_package_digest": package_digest})
    return r


def c_use(public: dict[str, Any], witness: dict[str, Any]) -> CircuitResult:
    """C_use: bounded-use authorization relation."""
    r = CircuitResult("C_use", True)
    auth = witness["authorization"]
    secret = b64d(witness["auth_secret_b64"])
    r.require(sha256(secret).hex() == public.get("secret_commitment"), "secret commitment mismatch")
    r.require(auth["buyer_public_key_b64"] == public.get("buyer_public_key_b64"), "buyer key mismatch")
    r.require(auth["mode"] == public.get("mode"), "mode mismatch")
    r.require(0 <= int(public.get("use_index")) < int(auth["cap"]), "use index outside cap")
    r.require(int(public.get("now", 0)) <= int(auth["expiry"]), "authorization expired")
    nf = sha256(secret + canonical_json({"auth_id": auth["auth_id"], "i": int(public["use_index"])})).hex()
    r.require(nf == public.get("use_nullifier"), "use nullifier mismatch")
    r.public_outputs.update({"use_nullifier": nf, "release_authorized": True})
    return r


def c_revoke(public: dict[str, Any], witness: dict[str, Any]) -> CircuitResult:
    """C_revoke: wallet-authorized monotone revocation relation."""
    r = CircuitResult("C_revoke", True)
    obj = witness["object"]
    r.require(_h(obj) == public.get("object_hash"), "object hash mismatch")
    r.require(public.get("old_status") == "Active", "old status not active")
    r.require(public.get("new_status") == "Revoked", "new status not revoked")
    r.require(int(public.get("new_version")) == int(public.get("old_version")) + 1, "status version not monotone")
    sig_digest = _h({"wallet": witness.get("wallet_key_id"), "object_hash": public.get("object_hash"), "new_version": public.get("new_version"), "nonce": witness.get("revocation_nonce")})
    r.require(sig_digest == public.get("revocation_authority_digest"), "revocation authority mismatch")
    r.public_outputs.update({"revoked_object_hash": public.get("object_hash"), "new_status_version": public.get("new_version")})
    return r


def c_audit(public: dict[str, Any], witness: dict[str, Any]) -> CircuitResult:
    """C_audit: append-only audit event binding relation."""
    r = CircuitResult("C_audit", True)
    event = witness["event"]
    event_hash = _h(event)
    r.require(event_hash == public.get("event_hash"), "event hash mismatch")
    prev = public.get("prev_audit_root")
    new_root = _h({"prev": prev, "event_hash": event_hash, "index": public.get("event_index")})
    r.require(new_root == public.get("new_audit_root"), "audit root mismatch")
    r.public_outputs.update({"new_audit_root": new_root, "event_hash": event_hash})
    return r


ALL_CIRCUITS: dict[str, Callable[..., CircuitResult]] = {
    "C_acct": c_acct,
    "C_tls": c_tls,
    "C_onb": c_onb,
    "C_match": c_match,
    "C_grant": c_grant,
    "C_release_practical": c_release_practical,
    "C_use": c_use,
    "C_revoke": c_revoke,
    "C_audit": c_audit,
}
