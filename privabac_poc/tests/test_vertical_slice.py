import pytest

from privabac_poc.oidc_fixture import ControlledOIDCIssuer, verify_rs256_id_token
from privabac_poc.vertical_slice import run_controlled_slice


def test_controlled_oidc_rs256_rejects_wrong_nonce():
    issuer = ControlledOIDCIssuer.generate("https://aa.example.invalid", "privabac-aa-demo")
    token = issuer.sign_id_token("subject-1", "nonce-a", now=1700000000)
    with pytest.raises(ValueError, match="nonce"):
        verify_rs256_id_token(
            token,
            issuer.public_key_pem,
            expected_issuer="https://aa.example.invalid",
            expected_audience="privabac-aa-demo",
            expected_nonce="nonce-b",
            now=1700000001,
        )


def test_controlled_vertical_slice_runs_with_networked_committee():
    result = run_controlled_slice()
    assert result["released"] == {"statement.bank_name": "Demo Bank"}
    assert result["committee"]["received_shares"] >= result["committee"]["threshold"]
    assert result["enforcement"]["replay_rejected"] is True
    assert result["enforcement"]["revoked_authorization_rejected"] is True
    assert result["registry"]["total_gas_units"] > 0
    assert result["registry"]["final_state_bytes"] > 0
