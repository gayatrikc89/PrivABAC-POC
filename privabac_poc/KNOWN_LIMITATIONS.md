# Known limitations

1. TLSNotary is fixture-backed. No live MPC-TLS notarization, browser capture,
   notary signature benchmark, or controlled live endpoint is included.
2. OIDC uses a controlled local RS256 issuer/verifier. Production zkLogin,
   provider JWKS rotation, and on-chain zkLogin verification are excluded.
3. Facebook remains conditional because no same-app account-binding endpoint
   was validated.
4. Update (revision R1): all nine relations now have Groth16 (arkworks 0.6.0,
   BN254) setup, proving and verification. `C_match`, `C_grant`, `C_use` and
   practical `C_release` are native Rust circuits. `C_acct`, `C_tls`, `C_onb`,
   `C_revoke` and `C_audit` import precompiled Circom R1CS matrices. The
   Python relations remain the reference checkers for the workflow harness.
   The imported relations are fixed-layout fixture instances (not general
   parsers), and the TLSNotary notary signature is checked outside the SNARK.
   Proofs are not composed across relations.
5. Practical `C_release` proves binding only. It does not prove HPKE sealing,
   AEAD ciphertext correctness, threshold-capsule correctness, or strict
   payment-for-correct-data fairness.
6. Registry freshness, nullifier non-membership, signatures, escrow, ledger
   time, and atomic transaction ordering are external state-machine checks.
7. The registry is an in-memory metered harness. Proxy gas units are not
   Ethereum, Sui, L2, or consortium-ledger gas.
8. The threshold committee uses local threads, simulated latency/jitter, and a
   2048-bit RFC 3526 MODP group with dealer-generated shares (not Ristretto255). It does not use independent hosts, production networking,
   verifiable DKG, slashing, or audited threshold cryptography.
9. IPFS content identifiers and receipts are modeled. No live pinning, fetch
   latency, retention pricing, provider diversity, or failure-rate study exists.
10. Peak RSS was unavailable in the benchmark process and is reported as null.
11. Deterministic setup seeds and generated keys are artifact-only and
    unsuitable for production ceremonies.
12. The Poseidon SNARK profile is not hash-equivalent to the Python SHA-256
    profile; fixture consistency is semantic only.
13. Merkle trees are fixed at depth 8, grants select at most four fields, and
    set predicates contain at most eight candidates.
14. The artifact does not prevent downstream buyer resharing or buyer-endpoint
    compromise after legitimate decryption.
15. Provenance establishes what the source endpoint returned, not the semantic
    truth of that data.
16. Freshness is snapshot-based; continuous freshness requires re-onboarding or
    a cooperative source.
17. Request discovery, timing, field selectors, buyer keys, prices, and
    nullifiers can leak metadata.
18. Availability remains an economic/liveness property, not a confidentiality
    guarantee.
19. Governance, verifier-key substitution, censorship, committee admission,
    and upgrade safety remain deployment risks.
20. Share verification binds each DLEQ proof to the verification key published for
    the node's index. Offline nodes are recorded as offline. Reasons for rejected
    shares appear in the error raised when fewer than t valid shares remain; no
    persistent per-node log is kept.
