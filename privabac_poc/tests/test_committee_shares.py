"""Share-verification behaviour that Section 12.1 of the manuscript relies on."""
import pytest

from privabac_poc import crypto as c
from privabac_poc.networked import CommitteeNetworkConfig, collect_threshold_shares

CTX = b"committee-share-test"


def _setup(n=4, t=3):
    ck = c.committee_keygen(n, t)
    cap = c.threshold_encrypt(ck.public_key, b"secret", CTX)
    vks = {s.index: s.verification_key for s in ck.shares}
    shares = [c.make_decryption_share(cap, s, CTX) for s in ck.shares]
    return ck, cap, vks, shares


def test_honest_shares_decrypt():
    ck, cap, vks, shares = _setup()
    assert c.threshold_decrypt(cap, shares, ck.threshold, CTX, committee_vks=vks) == b"secret"


def test_tampered_share_is_rejected_with_reason():
    ck, cap, vks, shares = _setup()
    shares[0] = dict(shares[0], d=str((int(shares[0]["d"]) * 2) % c.P))
    good, rejected = c.filter_decryption_shares(cap, shares, CTX, vks)
    assert len(good) == 3 and rejected == [{"index": 1, "reason": "DLEQ proof failed"}]
    # three honest shares remain, so decryption still succeeds
    assert c.threshold_decrypt(cap, shares, ck.threshold, CTX, committee_vks=vks) == b"secret"


def test_share_with_self_chosen_key_is_rejected():
    ck, cap, vks, shares = _setup()
    own = c.CommitteeShare(1, c._rand_scalar(), 0)
    own.verification_key = pow(c.G, own.share, c.P)
    forged = c.make_decryption_share(cap, own, CTX)
    assert c.verify_decryption_share(cap, forged, CTX)  # proof alone is consistent
    assert not c.verify_decryption_share(cap, forged, CTX, committee_vks=vks)
    # the forged share does not block release when t honest shares remain
    assert c.threshold_decrypt(cap, [forged] + shares[1:], ck.threshold, CTX, committee_vks=vks) == b"secret"


def test_quorum_failure_reports_each_reason():
    ck, cap, vks, shares = _setup()
    bad = dict(shares[0], d=str((int(shares[0]["d"]) * 2) % c.P))
    with pytest.raises(ValueError, match=r"node 1: DLEQ proof failed"):
        c.threshold_decrypt(cap, [bad, shares[1], shares[2]], ck.threshold, CTX, committee_vks=vks)


def test_duplicate_index_counts_once():
    ck, cap, vks, shares = _setup()
    with pytest.raises(ValueError, match="duplicate index"):
        c.threshold_decrypt(cap, [shares[0], shares[0], shares[1]], ck.threshold, CTX, committee_vks=vks)


def test_offline_nodes_are_recorded():
    ck, cap, vks, shares = _setup()
    cfg = CommitteeNetworkConfig(base_latency_ms=0, jitter_ms=0, processing_ms=0, drop_rate=1.0)
    out = collect_threshold_shares(cap, ck, CTX, cfg)
    assert out["dropped_count"] == 4 and not out["threshold_met"]
    assert all(s["status"].startswith("offline") for s in out["node_status"])
