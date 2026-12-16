//! Cross-backend chaining test: prove the arkworks C_grant relation against a
//! field root produced by the Circom C_onb circuit.
//!
//! Input: chain_input.json written by revision/circom_onb/run_onb.py.
//! If the Circom root and the arkworks gadget disagree, the Groth16 proof fails
//! verification, so a passing run is evidence that the two backends agree on the
//! value that C_grant consumes.

use anyhow::{bail, Context, Result};
use ark_bn254::{Bn254, Fr};
use ark_groth16::Groth16;
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use privabac_circuits::{
    grant_circuit::{
        authorization_id, authorization_secret_commitment, grant_nullifier, selected_root,
        wallet_authority_commitment, GrantCircuit, MAX_SELECTED_FIELDS,
    },
    hash::h_snark,
    merkle::{field_commitment, field_leaf, merkle_path, MERKLE_DEPTH},
    types::fr_from_string,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::Value;

fn fr_at(value: &Value) -> Result<Fr> {
    fr_from_string(value.as_str().context("expected a decimal string")?)
}

fn main() -> Result<()> {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "chain_input.json".into());
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
    let root = fr_at(&doc["root"])?;

    let fields = doc["fields"].as_array().context("fields array")?;
    // The tree is built over field *leaves*, i.e. H(FIELD_LEAF, [id, commitment]),
    // which is exactly what GrantCircuit::generate_constraints recomputes.
    let commitments: Vec<Fr> = fields
        .iter()
        .map(|f| {
            field_commitment(
                Fr::from(f["id"].as_u64().unwrap()),
                Fr::from(f["value"].as_u64().unwrap()),
                Fr::from(f["salt"].as_u64().unwrap()),
            )
        })
        .collect();
    let leaves: Vec<Fr> = fields
        .iter()
        .zip(&commitments)
        .map(|(f, c)| field_leaf(Fr::from(f["id"].as_u64().unwrap()), *c))
        .collect();
    let commitment0 = commitments[0];
    let field_id0 = Fr::from(fields[0]["id"].as_u64().unwrap());
    let path0 = merkle_path(&leaves, 0);

    // Public statement. Only the asset_root is under test; the rest is a
    // consistent self-contained grant.
    let buyer = Fr::from(0xB0B1_u64);
    let request = Fr::from(0x0E9_u64);
    let purpose = Fr::from(0xB01_u64);
    let expiry = 1_893_456_000u64;
    let cap = 1u64;
    let mode = 1u64;
    let auth_secret = Fr::from(0xA11CE_u64);
    let wallet_secret = Fr::from(0xB0B_u64);

    let mut ids = [Fr::from(0u64); MAX_SELECTED_FIELDS];
    let mut commitments = [Fr::from(0u64); MAX_SELECTED_FIELDS];
    let mut paths = [[Fr::from(0u64); MERKLE_DEPTH]; MAX_SELECTED_FIELDS];
    let mut indices = [0u8; MAX_SELECTED_FIELDS];
    ids[0] = field_id0;
    commitments[0] = commitment0;
    paths[0] = path0;
    indices[0] = 0;

    let sel_root = selected_root(1, &ids, &commitments);
    let secret_commitment = authorization_secret_commitment(auth_secret);
    let wallet_commitment = wallet_authority_commitment(wallet_secret);
    let auth_id = authorization_id(
        buyer,
        request,
        root,
        purpose,
        expiry,
        cap,
        mode,
        secret_commitment,
        sel_root,
    );

    let circuit = GrantCircuit {
        authorization_id: auth_id,
        buyer_public_key_commitment: buyer,
        request_id: request,
        asset_root: root,
        purpose_label_commitment: purpose,
        expiry,
        use_cap: cap,
        disclosure_mode: mode,
        authorization_secret_commitment: secret_commitment,
        wallet_authority_commitment: wallet_commitment,
        grant_nullifier: grant_nullifier(wallet_secret, auth_id),
        authorization_secret: auth_secret,
        wallet_secret,
        selected_field_ids: ids,
        selected_field_commitments: commitments,
        selected_paths: paths,
        selected_indices: indices,
        selected_count: 1,
    };

    // Recompute the root from the leaf and path exactly as the gadget does.
    let leaf0 = field_leaf(field_id0, commitment0);
    let mut cur = leaf0;
    for sibling in path0.iter() {
        cur = h_snark(3, &[cur, *sibling]);
    }
    println!("circom root      {root}");
    println!("arkworks root    {cur}");
    if cur != root {
        bail!("root mismatch: Circom and arkworks disagree");
    }

    let mut rng = ChaCha20Rng::from_seed([0x42u8; 32]);
    let pk = Groth16::<Bn254>::generate_random_parameters_with_reduction(circuit.clone(), &mut rng)?;
    let proof =
        Groth16::<Bn254>::create_random_proof_with_reduction(circuit.clone(), &pk, &mut rng)?;
    let pvk = Groth16::<Bn254>::process_vk(&pk.vk)?;
    let ok = Groth16::<Bn254>::verify_proof(&pvk, &proof, &circuit.public_inputs())?;
    if !ok {
        bail!("C_grant proof failed to verify against the Circom root");
    }
    let mut proof_bytes = Vec::new();
    proof.serialize_compressed(&mut proof_bytes)?;
    println!(
        "C_grant verified against the Circom root (proof {} bytes)",
        proof_bytes.len()
    );
    Ok(())
}
