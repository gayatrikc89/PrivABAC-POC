"""Reference implementation of the arkworks Poseidon profile used by the circuits.

Verified against the four arkworks KATs in findings/poseidon_profile.json by
circom_parity/run_parity.sh. Used to generate Circom constants and to compute
expected values in cross-backend tests.
"""

from __future__ import annotations

import json
from pathlib import Path

PROFILE = Path(__file__).resolve().parent.parent / "findings" / "poseidon_profile.json"


class Poseidon:
    def __init__(self, profile: Path = PROFILE):
        doc = json.loads(Path(profile).read_text())
        self.p = int(doc["modulus"])
        self.ark = [[int(x) for x in row] for row in doc["ark"]]
        self.mds = [[int(x) for x in row] for row in doc["mds"]]
        self.full = doc["full_rounds"]
        self.partial = doc["partial_rounds"]
        self.kats = doc["kats"]

    def permute(self, state):
        p, ark, mds = self.p, self.ark, self.mds
        half = self.full // 2
        s = list(state)
        for r in range(self.full + self.partial):
            s = [(s[i] + ark[r][i]) % p for i in range(3)]
            if r < half or r >= half + self.partial:
                s = [pow(x, 5, p) for x in s]
            else:
                s = [pow(s[0], 5, p), s[1], s[2]]
            s = [sum(mds[i][j] * s[j] for j in range(3)) % p for i in range(3)]
        return s

    def h(self, domain: int, xs) -> int:
        """h_snark(domain, xs): sponge over [domain, len(xs), *xs]."""
        buf = [domain % self.p, len(xs)] + [x % self.p for x in xs]
        st = [0, 0, 0]
        i = 0
        while len(buf) - i > 2:
            st[1] = (st[1] + buf[i]) % self.p
            st[2] = (st[2] + buf[i + 1]) % self.p
            st = self.permute(st)
            i += 2
        rem = len(buf) - i
        if rem == 2:
            st[1] = (st[1] + buf[i]) % self.p
            st[2] = (st[2] + buf[i + 1]) % self.p
        elif rem == 1:
            st[1] = (st[1] + buf[i]) % self.p
        return self.permute(st)[1]

    # Protocol domains, mirroring privabac-circuits/src/hash.rs.
    FIELD_COMMITMENT = 1
    FIELD_LEAF = 2
    MERKLE_NODE = 3
    EXTERNAL_DIGEST = 14
    RELEASE_PACKAGE = 15
    CONTENT_BINDING = 16
    REVOCATION_OBJECT = 20
    REVOCATION_DIGEST = 21
    AUDIT_RECEIPT = 22
    AUDIT_EVENT = 23
    AUDIT_INDEX = 24

    MERKLE_DEPTH = 8

    def empty_subtree_roots(self) -> list[int]:
        roots = [0]
        for _ in range(self.MERKLE_DEPTH):
            roots.append(self.h(self.MERKLE_NODE, [roots[-1], roots[-1]]))
        return roots

    def field_commitment(self, field_id: int, value: int, salt: int) -> int:
        return self.h(self.FIELD_COMMITMENT, [field_id, value, salt])

    def field_leaf(self, field_id: int, commitment: int) -> int:
        return self.h(self.FIELD_LEAF, [field_id, commitment])

    def leaf_for(self, field_id: int, value: int, salt: int) -> int:
        return self.field_leaf(field_id, self.field_commitment(field_id, value, salt))

    def merkle_root(self, leaves: list[int]) -> int:
        n = 1 << self.MERKLE_DEPTH
        layer = [x % self.p for x in leaves] + [0] * (n - len(leaves))
        for _ in range(self.MERKLE_DEPTH):
            layer = [
                self.h(self.MERKLE_NODE, [layer[i], layer[i + 1]])
                for i in range(0, len(layer), 2)
            ]
        return layer[0]

    def merkle_path(self, leaves: list[int], index: int) -> list[int]:
        n = 1 << self.MERKLE_DEPTH
        layer = [x % self.p for x in leaves] + [0] * (n - len(leaves))
        cursor = index
        path = []
        for _ in range(self.MERKLE_DEPTH):
            path.append(layer[cursor ^ 1])
            layer = [
                self.h(self.MERKLE_NODE, [layer[i], layer[i + 1]])
                for i in range(0, len(layer), 2)
            ]
            cursor >>= 1
        return path


def self_test() -> None:
    p = Poseidon()
    for kat in p.kats:
        got = p.h(kat["domain"], kat["inputs"])
        want = int(kat["output"])
        assert got == want, (kat, got, want)
    print(f"poseidon_ref: {len(p.kats)} KATs OK")


if __name__ == "__main__":
    self_test()
