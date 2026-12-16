# PrivABAC Circom spike (R1)

Time-boxed feasibility work for `Cacct` (OIDC/zkLogin account possession) and
`Ctls` (TLSNotary statement binding) on the Circom/Groth16/BN254 route.

The full findings, measurements, risks, and recommendation are in
[`../findings/w2_circom_spike.md`](../findings/w2_circom_spike.md).

## Quick start

```bash
bash tools/fetch_vendor.sh          # exact upstream commits + circom 2.2.3 build
node tools/gen_fixtures.mjs         # prototype RSA key, JWT, response, notary signature
node tools/make_variants.mjs        # template-sized and negative inputs
bash tools/build.sh                 # circom --O2, all size variants
bash tools/ptau.sh 19               # ~70 min prototype ptau preparation
bash tools/prove_demo.sh            # setup, contribute, prove, verify, tamper checks
```

`tools/fetch_vendor.sh` builds Circom from source with Cargo. `vendor/` and
`build/` are not committed.

## Prototype status

- The RSA key, notary key, JWT, TLS response, and ptau contribution are
  generated fixtures, not production material.
- `Ctl`s verifies the notary signature outside the SNARK; the circuit binds
  the response commitment and fixed-offset fields.
- `Cacct` uses a fixed-layout RS256 JWT profile, not a general JWT parser.
- No trusted-setup ceremony, Solidity deployment, gas measurement, or audit is
  included.

## Layout

| path | contents |
|---|---|
| `src/cacct_min.circom` | RSA-2048/SHA-256 JWT verification, claims, `acm`, nullifier, key hash |
| `src/ctls_min.circom` | response SHA-256 binding, account commitment, four field leaves/root, statement digest |
| `src/*_main*.circom` | fixed profile instantiations and size variants |
| `tools/gen_fixtures.mjs` | deterministic fixture contents (fresh prototype keys each run) |
| `tools/build.sh` | `circom --O2` builds and logs |
| `tools/prove_demo.sh` | Groth16 setup/prove/verify and tamper checks |
| `fixtures/` | committed fixture inputs, statement, signature, and profiles |
