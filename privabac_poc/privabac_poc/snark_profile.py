from __future__ import annotations

"""Independent SHA-256 relation oracle for the Groth16 semantic fixtures.

The Rust backend uses Poseidon over BN254. This module deliberately uses a
separate SHA-256 profile over the same raw semantic values. Agreement means the
two implementations enforce the same high-level relation, not that their
commitment bytes are interchangeable.
"""

import hashlib
from typing import Any

from .crypto import canonical_json

MERKLE_DEPTH = 8


def _h(domain: str, *values: Any) -> str:
    return hashlib.sha256(
        domain.encode("ascii") + b"\0" + canonical_json(list(values))
    ).hexdigest()


def _field_commitment(field_id: int, value: int, blinding: int) -> str:
    return _h("PrivABAC.snark-profile.field-commitment.v1", field_id, value, blinding)


def _field_leaf(field_id: int, commitment: str) -> str:
    return _h("PrivABAC.snark-profile.field-leaf.v1", field_id, commitment)


def _node(left: str, right: str) -> str:
    return _h("PrivABAC.snark-profile.merkle-node.v1", left, right)


def merkle_root_and_path(leaf: str, index: int) -> tuple[str, list[str]]:
    layer = ["0" * 64 for _ in range(1 << MERKLE_DEPTH)]
    layer[index] = leaf
    path: list[str] = []
    cursor = index
    for _ in range(MERKLE_DEPTH):
        path.append(layer[cursor ^ 1])
        layer = [_node(layer[i], layer[i + 1]) for i in range(0, len(layer), 2)]
        cursor >>= 1
    return layer[0], path


def root_from_path(leaf: str, path: list[str], index: int) -> str:
    current = leaf
    for level, sibling in enumerate(path):
        current = (
            _node(sibling, current)
            if (index >> level) & 1
            else _node(current, sibling)
        )
    return current


def _params_commitment(values: list[int], set_len: int) -> str:
    return _h("PrivABAC.snark-profile.predicate-parameters.v1", values, set_len)


def _selected_root(count: int, field_ids: list[int], commitments: list[str]) -> str:
    return _h(
        "PrivABAC.snark-profile.selected-root.v1",
        count,
        field_ids,
        commitments,
    )


def _secret_commitment(secret: int) -> str:
    return _h("PrivABAC.snark-profile.authorization-secret.v1", secret)


def _wallet_commitment(secret: int) -> str:
    return _h("PrivABAC.snark-profile.wallet-authority.v1", secret)


def _authorization_id(
    buyer: int,
    request: int,
    asset_root: str,
    purpose: int,
    expiry: int,
    cap: int,
    mode: int,
    secret_commitment: str,
    selected_root: str,
) -> str:
    return _h(
        "PrivABAC.snark-profile.authorization-id.v1",
        buyer,
        request,
        asset_root,
        purpose,
        expiry,
        cap,
        mode,
        secret_commitment,
        selected_root,
    )


def _use_nullifier(secret: int, auth_id: str, index: int) -> str:
    return _h("PrivABAC.snark-profile.use-nullifier.v1", secret, auth_id, index)


def build_python_relation(case: str, relation: str) -> dict[str, Any]:
    field_id, value, field_blinding, field_index = 101, 185000, 44001, 3
    field_commitment = _field_commitment(field_id, value, field_blinding)
    asset_root, path = merkle_root_and_path(
        _field_leaf(field_id, field_commitment), field_index
    )
    buyer, request, purpose = 55001, 66001, 77001
    expiry, cap, mode = 2_000_000_000, 2, 1
    auth_secret, wallet_secret = 88001, 99001
    ids = [field_id, 0, 0, 0]
    commitments = [field_commitment, "0" * 64, "0" * 64, "0" * 64]
    selected_root = _selected_root(1, ids, commitments)
    secret_commitment = _secret_commitment(auth_secret)
    auth_id = _authorization_id(
        buyer,
        request,
        asset_root,
        purpose,
        expiry,
        cap,
        mode,
        secret_commitment,
        selected_root,
    )
    state_version = 7
    registry_state = _h(
        "PrivABAC.snark-profile.registry-state.v1", auth_id, 1, state_version
    )
    use_index = cap if case == "over_cap" else 0
    use_nullifier = _use_nullifier(auth_secret, auth_id, use_index)

    public: dict[str, Any] = {
        "asset_root": asset_root,
        "buyer": buyer,
        "request": request,
        "purpose": purpose,
        "expiry": expiry,
        "cap": cap,
        "mode": mode,
        "authorization_secret_commitment": secret_commitment,
        "authorization_id": auth_id,
        "registry_state_digest": registry_state,
        "use_index": use_index,
        "use_nullifier": use_nullifier,
    }
    witness: dict[str, Any] = {
        "field_id": field_id,
        "field_value": value,
        "field_blinding": field_blinding,
        "field_commitment": field_commitment,
        "field_index": field_index,
        "field_path": path,
        "selected_count": 1,
        "selected_field_ids": ids,
        "selected_field_commitments": commitments,
        "authorization_secret": auth_secret,
        "wallet_secret": wallet_secret,
        "selected_root": selected_root,
        "status_version": state_version,
        "checked_epoch": 1_765_334_400,
    }

    if relation == "C_match":
        template_id = 2
        profile_id = 121001
        epoch = 1_765_334_400
        params = (
            [200001, 250000, 0, 0, 0, 0, 0, 0]
            if case == "wrong_predicate"
            else [100000, 250000, 0, 0, 0, 0, 0, 0]
        )
        params_commitment = _params_commitment(params, 0)
        public.update(
            {
                "predicate_template_id": template_id,
                "predicate_parameters_commitment": params_commitment,
                "platform_profile_id": profile_id,
                "epoch": epoch,
                "match_nullifier": _h(
                    "PrivABAC.snark-profile.match-nullifier.v1",
                    111001,
                    request,
                    asset_root,
                    template_id,
                    params_commitment,
                    profile_id,
                    epoch,
                ),
            }
        )
        witness.update(
            {
                "predicate_values": params,
                "set_len": 0,
                "match_secret": 111001,
            }
        )
        if case == "wrong_merkle_path":
            witness["field_path"] = list(path)
            witness["field_path"][0] = "f" * 64
    elif relation == "C_grant":
        public.update(
            {
                "wallet_authority_commitment": _wallet_commitment(wallet_secret),
                "grant_nullifier": _h(
                    "PrivABAC.snark-profile.grant-nullifier.v1",
                    wallet_secret,
                    auth_id,
                ),
            }
        )
        if case == "wrong_buyer_binding":
            public["buyer"] = buyer + 1
    elif relation == "C_use":
        if case == "replay_nullifier_mismatch":
            public["use_nullifier"] = "f" * 64
    elif relation == "C_release_practical":
        dek, dek_blinding = 131001, 141001
        dek_commitment = _h(
            "PrivABAC.snark-profile.dek-commitment.v1", dek, dek_blinding
        )
        tls_binding = _h(
            "PrivABAC.snark-profile.external-digest.v1",
            hashlib.sha256(b"controlled-aa-tlsnotary-statement-v1").hexdigest(),
        )
        package_binding = _h(
            "PrivABAC.snark-profile.external-digest.v1",
            hashlib.sha256(b"controlled-aa-release-package-bytes-v1").hexdigest(),
        )
        release_digest = _h(
            "PrivABAC.snark-profile.release-package.v1",
            auth_id,
            buyer,
            field_commitment,
            dek_commitment,
            tls_binding,
            registry_state,
            use_nullifier,
            mode,
            package_binding,
        )
        public.update(
            {
                "selected_field_commitment": field_commitment,
                "dek_commitment": dek_commitment,
                "tls_binding": tls_binding,
                "package_binding": package_binding,
                "release_package_digest": release_digest,
            }
        )
        witness.update({"dek": dek, "dek_blinding": dek_blinding})
        if case == "wrong_dek_opening":
            witness["dek"] = dek + 1
        elif case == "wrong_release_digest":
            public["release_package_digest"] = "f" * 64
    return {"public": public, "witness": witness}


def check_snark_profile_fixture(document: dict[str, Any]) -> bool:
    relation = document["semantic"]["relation"]
    profile = document["python_relation"]
    public, witness = profile["public"], profile["witness"]

    field_commitment = _field_commitment(
        witness["field_id"], witness["field_value"], witness["field_blinding"]
    )
    if field_commitment != witness["field_commitment"]:
        return False
    leaf = _field_leaf(witness["field_id"], field_commitment)
    if (
        root_from_path(leaf, witness["field_path"], witness["field_index"])
        != public["asset_root"]
    ):
        return False

    if relation == "C_match":
        params = witness["predicate_values"]
        if _params_commitment(params, witness["set_len"]) != public[
            "predicate_parameters_commitment"
        ]:
            return False
        template = public["predicate_template_id"]
        value = witness["field_value"]
        predicate_ok = (
            value == params[0]
            if template == 1
            else params[0] <= value <= params[1]
            if template == 2
            else value in params[: witness["set_len"]]
            if template == 3
            else False
        )
        expected_nullifier = _h(
            "PrivABAC.snark-profile.match-nullifier.v1",
            witness["match_secret"],
            public["request"],
            public["asset_root"],
            public["predicate_template_id"],
            public["predicate_parameters_commitment"],
            public["platform_profile_id"],
            public["epoch"],
        )
        return predicate_ok and expected_nullifier == public["match_nullifier"]

    selected_root = _selected_root(
        witness["selected_count"],
        witness["selected_field_ids"],
        witness["selected_field_commitments"],
    )
    if selected_root != witness["selected_root"]:
        return False
    secret_commitment = _secret_commitment(witness["authorization_secret"])
    if secret_commitment != public["authorization_secret_commitment"]:
        return False
    auth_id = _authorization_id(
        public["buyer"],
        public["request"],
        public["asset_root"],
        public["purpose"],
        public["expiry"],
        public["cap"],
        public["mode"],
        secret_commitment,
        selected_root,
    )
    if auth_id != public["authorization_id"]:
        return False

    if relation == "C_grant":
        return (
            _wallet_commitment(witness["wallet_secret"])
            == public["wallet_authority_commitment"]
            and _h(
                "PrivABAC.snark-profile.grant-nullifier.v1",
                witness["wallet_secret"],
                auth_id,
            )
            == public["grant_nullifier"]
        )

    expected_state = _h(
        "PrivABAC.snark-profile.registry-state.v1",
        auth_id,
        1,
        witness["status_version"],
    )
    expected_use_nullifier = _use_nullifier(
        witness["authorization_secret"], auth_id, public["use_index"]
    )
    if relation == "C_use":
        return (
            public["use_index"] < public["cap"]
            and witness["checked_epoch"] <= public["expiry"]
            and expected_state == public["registry_state_digest"]
            and expected_use_nullifier == public["use_nullifier"]
        )

    if relation == "C_release_practical":
        dek_commitment = _h(
            "PrivABAC.snark-profile.dek-commitment.v1",
            witness["dek"],
            witness["dek_blinding"],
        )
        release_digest = _h(
            "PrivABAC.snark-profile.release-package.v1",
            auth_id,
            public["buyer"],
            field_commitment,
            dek_commitment,
            public["tls_binding"],
            public["registry_state_digest"],
            public["use_nullifier"],
            public["mode"],
            public["package_binding"],
        )
        return (
            field_commitment == public["selected_field_commitment"]
            and dek_commitment == public["dek_commitment"]
            and expected_use_nullifier == public["use_nullifier"]
            and release_digest == public["release_package_digest"]
        )
    return False
