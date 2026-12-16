from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from typing import Any, Iterable, List, Tuple

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hexh(data: bytes) -> str:
    return data.hex()


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64d(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def commit(label: str, value: Any, salt: bytes | None = None) -> tuple[str, str]:
    """Domain-separated SHA-256 commitment used for the prototype.

    The paper may instantiate Pedersen/Poseidon commitments in circuits. This
    prototype uses SHA-256 commitments to drive data-flow tests and metrics.
    """
    salt = salt or os.urandom(16)
    digest = sha256(label.encode() + b"\x00" + canonical_json(value) + b"\x00" + salt)
    return hexh(digest), b64e(salt)


def merkle_root(leaves: Iterable[bytes]) -> str:
    layer = [sha256(b"leaf:" + leaf) for leaf in leaves]
    if not layer:
        return hexh(sha256(b"empty"))
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [sha256(b"node:" + layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return hexh(layer[0])


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> dict[str, str]:
    nonce = os.urandom(12)
    ct = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    return {"nonce": b64e(nonce), "ciphertext": b64e(ct)}


def aead_decrypt(key: bytes, enc: dict[str, str], aad: bytes) -> bytes:
    return ChaCha20Poly1305(key).decrypt(b64d(enc["nonce"]), b64d(enc["ciphertext"]), aad)


@dataclass
class BuyerKeyPair:
    private_key_b64: str
    public_key_b64: str

    @staticmethod
    def generate() -> "BuyerKeyPair":
        sk = x25519.X25519PrivateKey.generate()
        pk = sk.public_key()
        sk_raw = sk.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        pk_raw = pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return BuyerKeyPair(b64e(sk_raw), b64e(pk_raw))


def hpke_like_seal(public_key_b64: str, plaintext: bytes, context: bytes) -> dict[str, str]:
    """Small HPKE-like envelope: X25519 + HKDF-SHA256 + ChaCha20-Poly1305.

    This is intentionally named HPKE-like because it is not a full RFC 9180
    implementation. It is sufficient for end-to-end testing of buyer-bound key
    release. Replace with a proper HPKE library in production.
    """
    recipient_pk = x25519.X25519PublicKey.from_public_bytes(b64d(public_key_b64))
    eph_sk = x25519.X25519PrivateKey.generate()
    shared = eph_sk.exchange(recipient_pk)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"PrivABAC-HPKE-LIKE-v1" + context).derive(shared)
    eph_pk_raw = eph_sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    enc = aead_encrypt(key, plaintext, context)
    return {"kem": "X25519-HKDF-SHA256", "aead": "ChaCha20Poly1305", "eph_pk": b64e(eph_pk_raw), **enc}


def hpke_like_open(private_key_b64: str, envelope: dict[str, str], context: bytes) -> bytes:
    sk = x25519.X25519PrivateKey.from_private_bytes(b64d(private_key_b64))
    eph_pk = x25519.X25519PublicKey.from_public_bytes(b64d(envelope["eph_pk"]))
    shared = sk.exchange(eph_pk)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"PrivABAC-HPKE-LIKE-v1" + context).derive(shared)
    return aead_decrypt(key, envelope, context)


# RFC 3526 2048-bit MODP Group, used only for prototype threshold ElGamal.
P_HEX = """
FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E08
8A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD
3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E
7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899F
A5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05
98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C
62F356208552BB9ED529077096966D670C354E4ABC9804F1746C
08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC
07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956
AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF
""".replace("\n", "")
P = int(P_HEX, 16)
Q = (P - 1) // 2
G = 4  # generator for a large subgroup for test purposes


def _rand_scalar() -> int:
    return int.from_bytes(os.urandom(32), "big") % Q or 1


def _hash_to_scalar(*ints: int, ctx: bytes = b"") -> int:
    h = hashlib.sha256(ctx)
    for x in ints:
        h.update(x.to_bytes((x.bit_length() + 7) // 8 or 1, "big"))
    return int.from_bytes(h.digest(), "big") % Q


def _eval_poly(coeffs: list[int], x: int) -> int:
    acc = 0
    xp = 1
    for c in coeffs:
        acc = (acc + c * xp) % Q
        xp = (xp * x) % Q
    return acc


def _lagrange_at_zero(xs: list[int], i: int) -> int:
    xi = xs[i]
    num, den = 1, 1
    for j, xj in enumerate(xs):
        if j == i:
            continue
        num = (num * (-xj)) % Q
        den = (den * (xi - xj)) % Q
    return (num * pow(den, -1, Q)) % Q


@dataclass
class CommitteeShare:
    index: int
    share: int
    verification_key: int


@dataclass
class CommitteeKey:
    threshold: int
    public_key: int
    shares: list[CommitteeShare]


def committee_keygen(n: int = 3, threshold: int = 2) -> CommitteeKey:
    if threshold < 2 or threshold > n:
        raise ValueError("threshold must satisfy 2 <= threshold <= n")
    coeffs = [_rand_scalar() for _ in range(threshold)]
    shares = []
    for i in range(1, n + 1):
        s = _eval_poly(coeffs, i)
        shares.append(CommitteeShare(i, s, pow(G, s, P)))
    return CommitteeKey(threshold, pow(G, coeffs[0], P), shares)


def threshold_encrypt(public_key: int, plaintext: bytes, context: bytes) -> dict[str, Any]:
    r = _rand_scalar()
    X = pow(G, r, P)
    Z = pow(public_key, r, P)
    key = sha256(b"PrivABAC-THRESHOLD-ELGAMAL-v1" + context + Z.to_bytes((Z.bit_length() + 7) // 8, "big"))
    enc = aead_encrypt(key, plaintext, context)
    return {"group": "RFC3526-2048-demo", "X": str(X), **enc}


def make_decryption_share(capsule: dict[str, Any], share: CommitteeShare, context: bytes) -> dict[str, Any]:
    X = int(capsule["X"])
    d = pow(X, share.share, P)
    w = _rand_scalar()
    a1 = pow(G, w, P)
    a2 = pow(X, w, P)
    c = _hash_to_scalar(G, share.verification_key, X, d, a1, a2, ctx=context)
    z = (w + c * share.share) % Q
    return {"index": share.index, "d": str(d), "vk": str(share.verification_key), "proof": {"a1": str(a1), "a2": str(a2), "z": str(z)}}


def verify_decryption_share(
    capsule: dict[str, Any],
    ds: dict[str, Any],
    context: bytes,
    committee_vks: dict[int, int] | None = None,
) -> bool:
    """Check the DLEQ proof of one decryption share.

    When ``committee_vks`` (node index -> published verification key) is given, the
    share must also use the verification key published for its index. Without that
    check a node can prove consistency with a key of its own choosing.
    """
    X = int(capsule["X"])
    d = int(ds["d"])
    vk = int(ds["vk"])
    if committee_vks is not None and committee_vks.get(int(ds["index"])) != vk:
        return False
    a1 = int(ds["proof"]["a1"])
    a2 = int(ds["proof"]["a2"])
    z = int(ds["proof"]["z"])
    c = _hash_to_scalar(G, vk, X, d, a1, a2, ctx=context)
    return (pow(G, z, P) == (a1 * pow(vk, c, P)) % P) and (pow(X, z, P) == (a2 * pow(d, c, P)) % P)


def filter_decryption_shares(
    capsule: dict[str, Any],
    decryption_shares: list[dict[str, Any]],
    context: bytes,
    committee_vks: dict[int, int] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split shares into accepted shares and rejected ones, with a reason for each rejection."""
    good: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    seen: set[int] = set()
    for s in decryption_shares:
        idx = int(s.get("index", -1))
        if idx in seen:
            rejected.append({"index": idx, "reason": "duplicate index"})
        elif committee_vks is not None and committee_vks.get(idx) != int(s["vk"]):
            rejected.append({"index": idx, "reason": "verification key does not match the published key"})
        elif not verify_decryption_share(capsule, s, context):
            rejected.append({"index": idx, "reason": "DLEQ proof failed"})
        else:
            seen.add(idx)
            good.append(s)
    return good, rejected


def threshold_decrypt(
    capsule: dict[str, Any],
    decryption_shares: list[dict[str, Any]],
    threshold: int,
    context: bytes,
    committee_vks: dict[int, int] | None = None,
) -> bytes:
    good, rejected = filter_decryption_shares(capsule, decryption_shares, context, committee_vks)
    if len(good) < threshold:
        detail = "; ".join(f"node {r['index']}: {r['reason']}" for r in rejected) or "no shares rejected"
        raise ValueError(
            f"not enough valid threshold shares ({len(good)} of {threshold} required; {detail})"
        )
    selected = good[:threshold]
    xs = [int(s["index"]) for s in selected]
    Z = 1
    for i, s in enumerate(selected):
        lam = _lagrange_at_zero(xs, i)
        Z = (Z * pow(int(s["d"]), lam, P)) % P
    key = sha256(b"PrivABAC-THRESHOLD-ELGAMAL-v1" + context + Z.to_bytes((Z.bit_length() + 7) // 8, "big"))
    return aead_decrypt(key, capsule, context)
