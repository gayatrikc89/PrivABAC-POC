from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any

from .crypto import (
    BuyerKeyPair,
    aead_decrypt,
    aead_encrypt,
    b64d,
    b64e,
    canonical_json,
    commit,
    committee_keygen,
    hpke_like_open,
    hpke_like_seal,
    make_decryption_share,
    merkle_root,
    sha256,
    threshold_decrypt,
    threshold_encrypt,
)
from .tlsnotary_adapter import TLSNotaryPresentation, verify_tlsnotary_presentation
from .profile import PlatformProfile


@dataclass
class ZkLoginAccountProofFixture:
    issuer: str
    audience: str
    subject: str
    nonce: str
    salt_b64: str
    account_commitment: str

    @staticmethod
    def from_subject(subject: str, issuer: str = "https://facebook.com", audience: str = "privabac-demo") -> "ZkLoginAccountProofFixture":
        salt = os.urandom(16)
        account_commitment = commit("privabac.zklogin.account", {"issuer": issuer, "subject": subject}, salt)[0]
        return ZkLoginAccountProofFixture(issuer, audience, subject, "demo-nonce", b64e(salt), account_commitment)

    def verify(self, expected_subject: str) -> None:
        # Real deployment verifies the OIDC/JWT signature and zkLogin proof. The
        # fixture checks the same hidden account-binding value used by TLSNotary.
        if self.subject != expected_subject:
            raise ValueError("zkLogin subject and TLSNotary account-binding subject differ")
        recomputed = commit("privabac.zklogin.account", {"issuer": self.issuer, "subject": self.subject}, b64d(self.salt_b64))[0]
        if recomputed != self.account_commitment:
            raise ValueError("invalid zkLogin fixture commitment")


@dataclass
class FieldRecord:
    name: str
    type: str
    value: Any
    value_commitment: str
    commitment_salt_b64: str
    dek_b64: str
    dek_commitment: str
    dek_commitment_salt_b64: str
    ciphertext: dict[str, str]


@dataclass
class AssetPackage:
    asset_id: str
    account_commitment: str
    field_root: str
    fields: dict[str, FieldRecord]
    cid: str
    platform_domain: str
    tlsnotary_mode: str
    snapshot_epoch: int

    def public_manifest(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "account_commitment": self.account_commitment,
            "field_root": self.field_root,
            "cid": self.cid,
            "platform_domain": self.platform_domain,
            "tlsnotary_mode": self.tlsnotary_mode,
            "snapshot_epoch": self.snapshot_epoch,
            "fields": {k: {"type": v.type, "value_commitment": v.value_commitment, "dek_commitment": v.dek_commitment} for k, v in self.fields.items()},
        }


@dataclass
class BuyerRequest:
    request_id: str
    predicate: dict[str, Any]
    purpose: str
    mode: str
    price: int
    expiry: int
    buyer_public_key_b64: str


@dataclass
class Authorization:
    auth_id: str
    asset_id: str
    request_id: str
    buyer_public_key_b64: str
    mode: str
    expiry: int
    cap: int
    secret_commitment: str
    secret_envelope: dict[str, str]
    release_packages: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass
class RegistryState:
    assets: dict[str, AssetPackage] = field(default_factory=dict)
    requests: dict[str, BuyerRequest] = field(default_factory=dict)
    authorizations: dict[str, Authorization] = field(default_factory=dict)
    revoked: set[str] = field(default_factory=set)
    nullifiers: set[str] = field(default_factory=set)

    def register_asset(self, asset: AssetPackage) -> None:
        self.assets[asset.asset_id] = asset

    def post_request(self, request: BuyerRequest) -> None:
        self.requests[request.request_id] = request

    def grant(self, auth: Authorization) -> None:
        if auth.request_id not in self.requests:
            raise ValueError("unknown request")
        if auth.asset_id not in self.assets:
            raise ValueError("unknown asset")
        self.authorizations[auth.auth_id] = auth

    def revoke(self, auth_id: str) -> None:
        self.revoked.add(auth_id)


def onboard_from_tlsnotary(
    presentation: TLSNotaryPresentation,
    zklogin: ZkLoginAccountProofFixture,
    selected_fields: list[str],
    *,
    allow_fixture: bool = False,
    platform_profile: PlatformProfile | None = None,
    now: int | None = None,
) -> AssetPackage:
    verification = verify_tlsnotary_presentation(
        presentation,
        expected_server=(platform_profile.tls_server_name if platform_profile else "facebook.com"),
        allow_fixture=allow_fixture,
        platform_profile=platform_profile,
        now=now,
    )
    values = presentation.result_map()
    account_path = platform_profile.account_binding_path if platform_profile else "account.app_scoped_subject"
    account_subject = values.get(account_path)
    if not account_subject:
        raise ValueError(f"presentation lacks {account_path} binding")
    zklogin.verify(account_subject)

    records: dict[str, FieldRecord] = {}
    leaves = []
    epoch = int(presentation.raw.get("snapshot_epoch", time.time()))
    for name in selected_fields:
        if name not in values:
            raise ValueError(f"selected field {name!r} not in TLSNotary presentation")
        value = values[name]
        vcm, salt = commit("privabac.field.value", {"name": name, "value": value, "epoch": epoch})
        dek = os.urandom(32)
        kcm, ksalt = commit("privabac.field.dek", {"name": name, "dek": b64e(dek)})
        aad = canonical_json({"name": name, "epoch": epoch, "server": presentation.server_name})
        ciphertext = aead_encrypt(dek, canonical_json(value), aad)
        records[name] = FieldRecord(name, type(value).__name__, value, vcm, salt, b64e(dek), kcm, ksalt, ciphertext)
        leaves.append(canonical_json({"name": name, "type": type(value).__name__, "vcm": vcm, "epoch": epoch}))
    root = merkle_root(leaves)
    cid = sha256(canonical_json({"fields": {k: {"ct": v.ciphertext, "kcm": v.dek_commitment} for k, v in records.items()}, "root": root})).hex()
    asset_id = sha256(canonical_json({"cid": cid, "account_commitment": zklogin.account_commitment, "epoch": epoch})).hex()[:32]
    return AssetPackage(asset_id, zklogin.account_commitment, root, records, cid, presentation.server_name, verification["mode"], epoch)


def evaluate_predicate(asset: AssetPackage, request: BuyerRequest) -> dict[str, Any]:
    p = request.predicate
    kind = p["type"]
    if kind == "field_present":
        ok = p["field"] in asset.fields and asset.fields[p["field"]].value not in (None, "")
    elif kind == "numeric_gt":
        val = float(asset.fields[p["field"]].value)
        ok = val > float(p["threshold"])
    elif kind == "set_contains":
        value = asset.fields[p["field"]].value
        ok = p["member"] in value
    else:
        raise ValueError(f"unsupported predicate {kind}")
    # The Python control path returns a digest receipt. The separate Rust path
    # proves the corresponding practical relation with Groth16.
    proof_digest = sha256(canonical_json({"asset": asset.asset_id, "request": request.request_id, "predicate": p, "ok": ok})).hex()
    return {"ok": ok, "proof_digest": proof_digest, "predicate": p}


def create_authorization(
    asset: AssetPackage,
    request: BuyerRequest,
    buyer: BuyerKeyPair,
    committee_public_key: int,
    *,
    selected_fields: list[str] | None = None,
    cap: int = 1,
) -> Authorization:
    selected_fields = selected_fields or []
    auth_id = sha256(os.urandom(32)).hex()[:32]
    auth_secret = os.urandom(32)
    sac = sha256(auth_secret).hex()
    auth_ctx = canonical_json({"auth_id": auth_id, "asset_id": asset.asset_id, "request_id": request.request_id, "pkB": buyer.public_key_b64})
    sec_env = hpke_like_seal(buyer.public_key_b64, auth_secret, auth_ctx)
    release_packages: dict[str, dict[str, Any]] = {}
    if request.mode == "raw-field":
        for f in selected_fields:
            rec = asset.fields[f]
            ctx = canonical_json({"auth_id": auth_id, "field": f, "asset": asset.asset_id, "request": request.request_id})
            buyer_env = hpke_like_seal(buyer.public_key_b64, b64d(rec.dek_b64), ctx)
            capsule = threshold_encrypt(committee_public_key, canonical_json(buyer_env), ctx)
            release_packages[f] = {"ctx_b64": b64e(ctx), "capsule": capsule, "buyer_envelope_hash": sha256(canonical_json(buyer_env)).hex()}
    return Authorization(auth_id, asset.asset_id, request.request_id, buyer.public_key_b64, request.mode, min(request.expiry, int(time.time()) + 3600), cap, sac, sec_env, release_packages)


def use_authorization(
    registry: RegistryState,
    auth_id: str,
    buyer: BuyerKeyPair,
    committee_key,
    use_index: int = 0,
) -> dict[str, Any]:
    if auth_id in registry.revoked:
        raise ValueError("authorization revoked")
    auth = registry.authorizations[auth_id]
    if use_index >= auth.cap:
        raise ValueError("use cap exceeded")
    auth_ctx = canonical_json({"auth_id": auth.auth_id, "asset_id": auth.asset_id, "request_id": auth.request_id, "pkB": buyer.public_key_b64})
    auth_secret = hpke_like_open(buyer.private_key_b64, auth.secret_envelope, auth_ctx)
    if sha256(auth_secret).hex() != auth.secret_commitment:
        raise ValueError("authorization secret commitment mismatch")
    nf = sha256(auth_secret + canonical_json({"auth_id": auth_id, "i": use_index})).hex()
    if nf in registry.nullifiers:
        raise ValueError("nullifier replay")
    registry.nullifiers.add(nf)

    if auth.mode == "predicate-only":
        return {"mode": "predicate-only", "nullifier": nf, "result": "verified-predicate"}

    asset = registry.assets[auth.asset_id]
    released: dict[str, Any] = {}
    for field_name, pkg in auth.release_packages.items():
        ctx = b64d(pkg["ctx_b64"])
        # Query every committee node (n), exactly as the vertical slice does, so
        # the two paths measure the same committee work; t is the threshold that
        # threshold_decrypt enforces.
        shares = [make_decryption_share(pkg["capsule"], s, ctx) for s in committee_key.shares]
        buyer_env = threshold_decrypt(
            pkg["capsule"], shares, committee_key.threshold, ctx,
            committee_vks={s.index: s.verification_key for s in committee_key.shares},
        )
        dek = hpke_like_open(buyer.private_key_b64, __import__("json").loads(buyer_env), ctx)
        rec = asset.fields[field_name]
        aad = canonical_json({"name": field_name, "epoch": asset.snapshot_epoch, "server": asset.platform_domain})
        released[field_name] = __import__("json").loads(aead_decrypt(dek, rec.ciphertext, aad))
    return {"mode": "raw-field", "nullifier": nf, "released": released}
