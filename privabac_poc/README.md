# PrivABAC Groth16 Evaluation Artifact

This repository is the controlled PrivABAC evaluation artifact. It combines:

- deterministic Python relation checkers for all named PrivABAC relations;
- real arkworks Groth16 proofs over BN254 for `C_match`, `C_grant`,
  `C_use`, and practical `C_release`;
- a controlled AA/FIP flow with local RS256 OIDC verification,
  profile-constrained TLSNotary fixtures, a metered registry, and a local
  threshold-release harness;
- reproducible benchmarks, CSV summaries, and paper figures.

It is not a production wallet or live deployment.

## Implemented proof backend

The Rust workspace is under `snark/` and pins arkworks crates to `0.6.0`.
`privabac-snark-cli` provides:

```text
setup    Generate compressed proving and verifying keys.
prove    Prove a deterministic JSON fixture and write ordered public inputs.
verify   Verify a compressed proof against versioned public-input JSON.
bench    Run one warm-up plus measured setup/prove/verify iterations.
fixtures Regenerate all valid and invalid fixtures.
demo     Prove and verify all four practical-profile circuits.
```

Example:

```bash
cd snark
cargo run --release -p privabac-snark-cli -- setup --circuit match --out ../artifacts/snark/match
cargo run --release -p privabac-snark-cli -- prove --circuit match --fixture ../fixtures/snark/match_valid.json --pk ../artifacts/snark/match/proving.key --proof ../artifacts/snark/match/proof.bin --public ../artifacts/snark/match/public.json
cargo run --release -p privabac-snark-cli -- verify --circuit match --vk ../artifacts/snark/match/verifying.key --proof ../artifacts/snark/match/proof.bin --public ../artifacts/snark/match/public.json
```

Keys use a deterministic artifact seed for reproducibility. They are unsuitable
for a production ceremony.

## Hash profiles

The Groth16 path defines `H_snark` as arkworks Poseidon over BN254 `Fr` with
rate 2, capacity 1, alpha 5, 8 full rounds, 57 partial rounds, Grain-LFSR
constants, and fixed domain/arity prefixes.

The Python relation layer deliberately retains its SHA-256 profile. Shared
fixtures carry the same semantic raw values, but the two commitment encodings
are not claimed to be interchangeable. External 256-bit SHA-256 digests are
canonicalized as two big-endian 128-bit limbs before Poseidon compression.
JSON field elements are canonical decimal strings.

See `CIRCUIT_SPEC.md` for exact public inputs, witnesses, constraints, and
excluded checks.

## Controlled demo

Build the release CLI, then run:

```bash
python tools/run_groth16_demo.py --out demo_groth16_output.json
```

The demo exercises controlled local OIDC verification, TLSNotary fixture
validation, asset commitment/encryption, all four Groth16 proofs, prototype
threshold release, audit events, revocation, and replay rejection.

## Reproduce evaluation

PowerShell:

```powershell
.\tools\run_all_artifacts.ps1
```

Shell:

```bash
bash tools/run_all_artifacts.sh
```

Individual benchmark:

```bash
bash tools/run_snark_benchmarks.sh 20
python tools/make_graphs.py
```

Generated outputs:

- `benchmarks/control_path.json`
- `benchmarks/controlled_vertical_slice.json`
- `benchmarks/snark_groth16.json`
- `benchmarks/snark_groth16_20.json`
- `benchmarks/summary.csv`
- `figures/generated/*.pdf`

## Scope

Real in this artifact:

- Poseidon/R1CS constraints and BN254 Groth16 setup, proving, and verification;
- depth-8 Poseidon Merkle inclusion;
- equality, inclusive range, and bounded set-membership matching;
- authorization, buyer, purpose, expiry, cap, mode, selected-field, state,
  nullifier, field-opening, DEK-opening, and release-package bindings;
- local RS256 JWT signing and verification;
- prototype AEAD, buyer envelopes, threshold release, DLEQ share checks,
  replay rejection, and revocation.

Excluded or controlled:

- live TLSNotary MPC-TLS and browser capture;
- production zkLogin and live Facebook account binding;
- strict in-circuit HPKE, AEAD, and threshold-capsule correctness;
- real-chain gas and public-network ordering;
- live IPFS and independent committee hosts;
- prevention of downstream resharing, semantic truth, continuous freshness,
  metadata privacy, guaranteed availability, and governance correctness.

The practical release proof supports binding and dispute evidence. It does not
establish payment-for-correct-raw-data fairness without an external
deterministic verifier or a commit-then-reveal/optimistic dispute mechanism.
