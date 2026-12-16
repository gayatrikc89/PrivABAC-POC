# PrivABAC circuit specification

## Backend profile

- Proof system: Groth16 over BN254.
- Implementation: arkworks `0.6.0`.
- Serialization: arkworks compressed canonical serialization.
- Field JSON: canonical base-10 strings in `[0, Fr::MODULUS)`.
- Merkle tree: depth 8, padded to 256 leaves.
- Selected grant fields: at most 4.
- Set-membership candidates: at most 8.

### `H_snark`

`H_snark(domain, values)` is Poseidon over BN254 `Fr` with:

- rate 2 and capacity 1;
- S-box exponent 5;
- 8 full rounds and 57 partial rounds;
- arkworks Grain-LFSR round constants and MDS generation;
- absorbed prefix `[domain, arity]`.

The known-answer test is:

```text
H_snark(999, [1]) =
7475795091138835583631438479883420351505553069797368105736194731117606816477
```

This differs from the Python SHA-256 commitment profile. Fixture agreement means
semantic agreement over shared raw values, not hash equivalence.

External SHA-256 digests are split into two unsigned big-endian 128-bit limbs,
converted to `Fr`, and Poseidon-compressed under the external-digest domain.

## `C_match`

Public inputs, in order:

1. request id;
2. asset root;
3. predicate template id;
4. predicate-parameter commitment;
5. platform-profile id;
6. epoch;
7. match nullifier.

Private witness:

- field id, unsigned 64-bit value, and commitment blinding;
- depth-8 Merkle path and index;
- request-scoped match secret;
- eight predicate values and bounded set length.

Constraints:

- open the Poseidon field commitment;
- derive the field leaf and verify Merkle inclusion;
- open the predicate-parameter commitment;
- enforce template id 1, 2, or 3;
- evaluate equality, inclusive range, or set membership over at most 8 values;
- derive the match nullifier over the secret, request, asset root, template,
  parameter commitment, profile, and epoch.

Supported claim: the committed included field satisfies the bound predicate
without disclosing its value.

Excluded checks: request publication, buyer accreditation, registry freshness,
and semantic truth of the source value.

## `C_grant`

Public inputs, in order:

1. authorization id;
2. buyer public-key commitment;
3. request id;
4. asset root;
5. purpose-label commitment;
6. expiry;
7. use cap;
8. disclosure mode;
9. authorization-secret commitment;
10. wallet-authority commitment;
11. grant nullifier.

Private witness:

- authorization secret and wallet secret;
- up to four selected field ids and commitments;
- depth-8 path/index for each selected field;
- selected-field count.

Constraints:

- open the authorization-secret and wallet-authority commitments;
- constrain selected count to at most four;
- verify each active selected field against the asset root;
- require inactive slots to be zero;
- bind selected fields into a fixed-size selected-root hash;
- recompute the authorization id over buyer, request, root, purpose, expiry,
  cap, mode, secret commitment, and selected root;
- derive the wallet grant nullifier.

Supported claim: the wallet-authority secret created the exact buyer-bound,
field-scoped authorization represented by the public id.

Excluded checks: human consent UI, escrow, registry uniqueness, and live wallet
signature verification.

## `C_use`

Public inputs, in order:

1. authorization id;
2. buyer public-key commitment;
3. purpose-label commitment;
4. expiry;
5. use cap;
6. disclosure mode;
7. registry-state digest;
8. checked epoch;
9. use index;
10. use nullifier;
11. authorization-secret commitment.

Private witness:

- authorization secret;
- request id, asset root, and selected root;
- registry status version.

Constraints:

- open the authorization-secret commitment;
- reconstruct the authorization id and therefore bind buyer and purpose;
- enforce `checked_epoch <= expiry`;
- enforce `use_index < cap`;
- recompute the active-state digest from authorization id and status version;
- derive the use nullifier from secret, authorization id, and use index.

Supported claim: the prover knows the secret for an active-state authorization
whose requested use is within cap and the checked epoch is not expired.

Excluded checks: current ledger time, state freshness, nullifier non-membership,
transaction signature, escrow, and atomic reservation. The registry performs
these checks.

## Practical `C_release`

Public inputs, in order:

1. authorization id;
2. buyer public-key commitment;
3. asset root;
4. selected field commitment;
5. DEK commitment;
6. release-package digest;
7. TLSNotary statement binding;
8. registry-state digest;
9. use nullifier;
10. disclosure mode;
11. field id;
12. package SHA-256 high limb;
13. package SHA-256 low limb;
14. use index.

Private witness:

- field value, blinding, path, and index;
- DEK and DEK blinding;
- authorization secret;
- hidden request id, purpose, expiry, and cap.

Constraints:

- open the selected field commitment and verify asset inclusion;
- open the DEK commitment;
- reconstruct the single-field selected root and authorization id;
- recompute the use nullifier;
- Poseidon-bind the opaque package-byte SHA-256 limbs;
- recompute the release-package digest over authorization, buyer, selected
  field, DEK commitment, TLS statement, registry state, use nullifier, mode,
  and package-byte binding.

Supported claim: the published package digest is bound to a valid selected
field opening, DEK opening, authorization, buyer, state, use, TLS statement,
mode, and opaque package bytes.

Excluded checks: TLSNotary signature validity, HPKE sealing, AEAD encryption,
threshold-capsule construction, current registry freshness, and fair exchange.
These remain external. This practical profile supports binding and dispute
evidence, not cryptographic payment-for-correct-data.

## Relation-only circuits

`C_acct`, `C_tls`, `C_onb`, `C_revoke`, and `C_audit` remain executable Python
relations. Full OIDC/JWT parsing, TLSNotary verification, strict release, and
their production cryptographic stacks are not implemented in Groth16.

## Fixture and proof tests

The artifact provides 11 deterministic valid/invalid fixtures. Tests cover:

- Python SHA-profile acceptance/rejection consistency;
- Rust constraint satisfaction for every fixture;
- real Groth16 setup/prove/verify for all four circuits;
- rejection after independently tampering every public input;
- wrong predicates, paths, buyer bindings, openings, digests, over-cap uses,
  and nullifier mismatches;
- registry-level replay and revocation rejection.
