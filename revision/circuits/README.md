# Circom circuits in the revision artifact

This directory holds the Circom sources for the relations the original Python
prototype did not prove. They are compiled with Circom 2.2.3 and proved with
Groth16 on BN254.

## Relations and where they live

| Relation | Source | Status | Measured on this branch |
|---|---|---|---|
| `C_acct` | `circom/src/cacct_main*.circom` | circuit + prove/verify | 483,443 R1CS; arkworks Groth16: 800.16 ms prove, 1.08 ms verify (20 runs) |
| `C_tls` | `circom/src/ctls_main*.circom` | circuit + prove/verify | 193,045 R1CS; arkworks Groth16: 361.55 ms prove, 1.24 ms verify (20 runs) |
| `C_onb` | `../circom_onb/onb.circom` | circuit + prove/verify + chains into `C_grant` | `Onb3`: 9,234 non-linear constraints |
| `C_match` | `privabac_poc/snark/crates/privabac-circuits` | arkworks, already in V6 | — |
| `C_grant` | same | arkworks, already in V6 | — |
| `C_use` | same | arkworks, already in V6 | — |
| `C_release` | same | arkworks, already in V6 | — |
| `C_revoke` | `../circom_extra/revoke_audit.circom` (`Revoke`) | circuit + prove/verify + negative test | 1,945 non-linear, ~0.36 s prove |
| `C_audit` | `../circom_extra/revoke_audit.circom` (`Audit`) | circuit + prove/verify + negative test | 10,494 non-linear, ~0.82 s prove |

`C_acct`, `C_tls` and `C_onb` reproduce the arkworks Poseidon profile
(`../circom_parity/`), so their outputs are the values the arkworks relations
consume. `../circom_onb/run_onb.py` writes `chain_input.json`, and
`cargo run -p privabac-circuits --example chain_grant -- chain_input.json`
proves `C_grant` against the root that the Circom circuit produced. The proof
verifies.

## Reproducing `C_acct` and `C_tls`

```bash
bash tools/fetch_vendor.sh   # pinned upstream revisions + circom 2.2.3
node tools/gen_fixtures.mjs  # prototype RSA key, JWT, response, notary signature
node tools/make_variants.mjs
bash tools/build.sh          # circom --O2, all size variants
bash tools/ptau.sh 19        # ~70 min prototype ptau
bash tools/prove_demo.sh     # setup, contribute, prove, verify, tamper checks
```

`vendor/` and `build/` are not committed; `tools/fetch_vendor.sh` pins every
upstream commit. The fixtures under `fixtures/` are the exact prototype inputs
used for the numbers above, except that `gen_fixtures.mjs` generates fresh
prototype keys, so a regenerate produces structurally identical but
byte-different material.

## What these circuits do not do

See `../findings/w2_circom_spike.md` sections 3.4 (C_acct) and 4.4 (C_tls).
The short version: fixed JWT/response profiles, not general parsers; the
TLSNotary notary signature is verified outside the SNARK; no trusted-setup
ceremony, audit or production key material.

Note: constraint counts and timings in the table are the arkworks Groth16
measurements in `benchmark/results/summary.json` (the figures used in the
manuscript). Earlier spike figures (snarkjs, seconds-scale proving, 193,043
constraints for `C_tls`) are superseded.
