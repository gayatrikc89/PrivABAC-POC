from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .crypto import b64e, b64d, canonical_json, commit
from .protocol import ZkLoginAccountProofFixture


@lru_cache(maxsize=8)
def _load_private_key(pem: bytes):
    return serialization.load_pem_private_key(pem, password=None)


@lru_cache(maxsize=8)
def _load_public_key(pem: bytes):
    return serialization.load_pem_public_key(pem)


def _b64url_json(obj: dict[str, Any]) -> str:
    return b64e(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())


def _b64url_decode_json(data: str) -> dict[str, Any]:
    return json.loads(b64d(data).decode())


@dataclass
class ControlledOIDCIssuer:
    issuer: str
    audience: str
    private_key_pem: bytes
    public_key_pem: bytes
    key_id: str = "controlled-key-1"

    @staticmethod
    def generate(issuer: str, audience: str, key_id: str = "controlled-key-1") -> "ControlledOIDCIssuer":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        public_pem = key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return ControlledOIDCIssuer(issuer, audience, private_pem, public_pem, key_id)

    def sign_id_token(self, subject: str, nonce: str, *, lifetime_seconds: int = 3600, now: int | None = None) -> str:
        now = int(time.time()) if now is None else int(now)
        header = {"alg": "RS256", "typ": "JWT", "kid": self.key_id}
        payload = {
            "iss": self.issuer,
            "aud": self.audience,
            "sub": subject,
            "nonce": nonce,
            "iat": now,
            "exp": now + lifetime_seconds,
        }
        signing_input = f"{_b64url_json(header)}.{_b64url_json(payload)}".encode()
        key = _load_private_key(self.private_key_pem)
        sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        return signing_input.decode() + "." + b64e(sig)


def verify_rs256_id_token(
    token: str,
    public_key_pem: bytes,
    *,
    expected_issuer: str,
    expected_audience: str,
    expected_nonce: str,
    now: int | None = None,
) -> dict[str, Any]:
    now = int(time.time()) if now is None else int(now)
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("JWT must contain three segments")
    header = _b64url_decode_json(parts[0])
    if header.get("alg") != "RS256" or header.get("typ") != "JWT":
        raise ValueError("unsupported controlled OIDC token header")
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    sig = b64d(parts[2])
    public_key = _load_public_key(public_key_pem)
    public_key.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())
    payload = _b64url_decode_json(parts[1])
    if payload.get("iss") != expected_issuer:
        raise ValueError("issuer mismatch")
    aud = payload.get("aud")
    if isinstance(aud, list):
        if expected_audience not in aud:
            raise ValueError("audience mismatch")
    elif aud != expected_audience:
        raise ValueError("audience mismatch")
    if payload.get("nonce") != expected_nonce:
        raise ValueError("nonce mismatch")
    if int(payload.get("exp", 0)) < now:
        raise ValueError("token expired")
    if "sub" not in payload or not isinstance(payload["sub"], str):
        raise ValueError("missing subject")
    return payload


def zklogin_fixture_from_verified_jwt(
    token: str,
    public_key_pem: bytes,
    *,
    expected_issuer: str,
    expected_audience: str,
    expected_nonce: str,
    now: int | None = None,
    salt: bytes | None = None,
) -> ZkLoginAccountProofFixture:
    claims = verify_rs256_id_token(
        token,
        public_key_pem,
        expected_issuer=expected_issuer,
        expected_audience=expected_audience,
        expected_nonce=expected_nonce,
        now=now,
    )
    salt = salt or b"controlled-oidc-salt-v1"
    acm = commit("privabac.zklogin.account", {"issuer": claims["iss"], "subject": claims["sub"]}, salt)[0]
    return ZkLoginAccountProofFixture(claims["iss"], claims["aud"], claims["sub"], claims["nonce"], b64e(salt), acm)
