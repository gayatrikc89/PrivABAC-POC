use crate::{
    hash::{domain, h_snark, h_snark_var},
    merkle::{compute_root_var, MERKLE_DEPTH},
    types::{
        fr_array_from_strings, fr_array_to_strings, fr_from_string, fr_to_string, SemanticSection,
    },
};
use anyhow::Result;
use ark_bn254::Fr;
use ark_r1cs_std::{
    alloc::AllocVar, boolean::Boolean, cmp::CmpGadget, eq::EqGadget, fields::fp::FpVar,
    uint64::UInt64,
};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use serde::{Deserialize, Serialize};

pub const MAX_SELECTED_FIELDS: usize = 4;
pub const GRANT_PUBLIC_NAMES: [&str; 11] = [
    "authorization_id",
    "buyer_public_key_commitment",
    "request_id",
    "asset_root",
    "purpose_label_commitment",
    "expiry",
    "use_cap",
    "disclosure_mode",
    "authorization_secret_commitment",
    "wallet_authority_commitment",
    "grant_nullifier",
];

#[derive(Clone, Debug)]
pub struct GrantCircuit {
    pub authorization_id: Fr,
    pub buyer_public_key_commitment: Fr,
    pub request_id: Fr,
    pub asset_root: Fr,
    pub purpose_label_commitment: Fr,
    pub expiry: u64,
    pub use_cap: u64,
    pub disclosure_mode: u64,
    pub authorization_secret_commitment: Fr,
    pub wallet_authority_commitment: Fr,
    pub grant_nullifier: Fr,
    pub authorization_secret: Fr,
    pub wallet_secret: Fr,
    pub selected_field_ids: [Fr; MAX_SELECTED_FIELDS],
    pub selected_field_commitments: [Fr; MAX_SELECTED_FIELDS],
    pub selected_paths: [[Fr; MERKLE_DEPTH]; MAX_SELECTED_FIELDS],
    pub selected_indices: [u8; MAX_SELECTED_FIELDS],
    pub selected_count: u64,
}

pub fn selected_root(
    count: u64,
    field_ids: &[Fr; MAX_SELECTED_FIELDS],
    commitments: &[Fr; MAX_SELECTED_FIELDS],
) -> Fr {
    let mut inputs = Vec::with_capacity(1 + MAX_SELECTED_FIELDS * 2);
    inputs.push(Fr::from(count));
    for i in 0..MAX_SELECTED_FIELDS {
        inputs.push(field_ids[i]);
        inputs.push(commitments[i]);
    }
    h_snark(domain::SELECTED_ROOT, &inputs)
}

#[allow(clippy::too_many_arguments)]
pub fn authorization_id(
    buyer: Fr,
    request: Fr,
    asset_root: Fr,
    purpose: Fr,
    expiry: u64,
    cap: u64,
    mode: u64,
    secret_commitment: Fr,
    selected_root: Fr,
) -> Fr {
    h_snark(
        domain::AUTHORIZATION_ID,
        &[
            buyer,
            request,
            asset_root,
            purpose,
            Fr::from(expiry),
            Fr::from(cap),
            Fr::from(mode),
            secret_commitment,
            selected_root,
        ],
    )
}

pub fn authorization_secret_commitment(secret: Fr) -> Fr {
    h_snark(domain::AUTH_SECRET, &[secret])
}

pub fn wallet_authority_commitment(secret: Fr) -> Fr {
    h_snark(domain::WALLET_AUTHORITY, &[secret])
}

pub fn grant_nullifier(wallet_secret: Fr, authorization_id: Fr) -> Fr {
    h_snark(domain::GRANT_NULLIFIER, &[wallet_secret, authorization_id])
}

pub fn authorization_id_var(
    buyer: FpVar<Fr>,
    request: FpVar<Fr>,
    asset_root: FpVar<Fr>,
    purpose: FpVar<Fr>,
    expiry: FpVar<Fr>,
    cap: FpVar<Fr>,
    mode: FpVar<Fr>,
    secret_commitment: FpVar<Fr>,
    selected_root: FpVar<Fr>,
) -> Result<FpVar<Fr>, SynthesisError> {
    h_snark_var(
        domain::AUTHORIZATION_ID,
        &[
            buyer,
            request,
            asset_root,
            purpose,
            expiry,
            cap,
            mode,
            secret_commitment,
            selected_root,
        ],
    )
}

impl GrantCircuit {
    pub fn public_inputs(&self) -> Vec<Fr> {
        vec![
            self.authorization_id,
            self.buyer_public_key_commitment,
            self.request_id,
            self.asset_root,
            self.purpose_label_commitment,
            Fr::from(self.expiry),
            Fr::from(self.use_cap),
            Fr::from(self.disclosure_mode),
            self.authorization_secret_commitment,
            self.wallet_authority_commitment,
            self.grant_nullifier,
        ]
    }
}

impl ConstraintSynthesizer<Fr> for GrantCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let auth_id = FpVar::new_input(cs.clone(), || Ok(self.authorization_id))?;
        let buyer = FpVar::new_input(cs.clone(), || Ok(self.buyer_public_key_commitment))?;
        let request = FpVar::new_input(cs.clone(), || Ok(self.request_id))?;
        let asset_root = FpVar::new_input(cs.clone(), || Ok(self.asset_root))?;
        let purpose = FpVar::new_input(cs.clone(), || Ok(self.purpose_label_commitment))?;
        let expiry = FpVar::new_input(cs.clone(), || Ok(Fr::from(self.expiry)))?;
        let cap = FpVar::new_input(cs.clone(), || Ok(Fr::from(self.use_cap)))?;
        let mode = FpVar::new_input(cs.clone(), || Ok(Fr::from(self.disclosure_mode)))?;
        let secret_commitment =
            FpVar::new_input(cs.clone(), || Ok(self.authorization_secret_commitment))?;
        let wallet_commitment =
            FpVar::new_input(cs.clone(), || Ok(self.wallet_authority_commitment))?;
        let public_nullifier = FpVar::new_input(cs.clone(), || Ok(self.grant_nullifier))?;

        let secret = FpVar::new_witness(cs.clone(), || Ok(self.authorization_secret))?;
        h_snark_var(domain::AUTH_SECRET, &[secret])?.enforce_equal(&secret_commitment)?;
        let wallet_secret = FpVar::new_witness(cs.clone(), || Ok(self.wallet_secret))?;
        h_snark_var(domain::WALLET_AUTHORITY, &[wallet_secret.clone()])?
            .enforce_equal(&wallet_commitment)?;

        let selected_count = UInt64::new_witness(cs.clone(), || Ok(self.selected_count))?;
        selected_count
            .is_le(&UInt64::constant(MAX_SELECTED_FIELDS as u64))?
            .enforce_equal(&Boolean::TRUE)?;
        let mut selected_hash_inputs = vec![selected_count.to_fp()?];
        for i in 0..MAX_SELECTED_FIELDS {
            let active = UInt64::constant(i as u64).is_lt(&selected_count)?;
            let field_id = FpVar::new_witness(cs.clone(), || Ok(self.selected_field_ids[i]))?;
            let commitment =
                FpVar::new_witness(cs.clone(), || Ok(self.selected_field_commitments[i]))?;
            let leaf = h_snark_var(domain::FIELD_LEAF, &[field_id.clone(), commitment.clone()])?;
            let root = compute_root_var(
                cs.clone(),
                leaf,
                &self.selected_paths[i],
                self.selected_indices[i],
            )?;
            root.conditional_enforce_equal(&asset_root, &active)?;
            field_id
                .conditional_enforce_equal(&FpVar::Constant(Fr::from(0u64)), &!active.clone())?;
            commitment.conditional_enforce_equal(&FpVar::Constant(Fr::from(0u64)), &!active)?;
            selected_hash_inputs.push(field_id);
            selected_hash_inputs.push(commitment);
        }
        let selected_root = h_snark_var(domain::SELECTED_ROOT, &selected_hash_inputs)?;
        authorization_id_var(
            buyer,
            request,
            asset_root,
            purpose,
            expiry,
            cap,
            mode,
            secret_commitment,
            selected_root,
        )?
        .enforce_equal(&auth_id)?;
        h_snark_var(domain::GRANT_NULLIFIER, &[wallet_secret, auth_id])?
            .enforce_equal(&public_nullifier)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SelectedFieldJson {
    pub field_id: String,
    pub commitment: String,
    pub path: [String; MERKLE_DEPTH],
    pub index: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GrantPublicJson {
    pub authorization_id: String,
    pub buyer_public_key_commitment: String,
    pub request_id: String,
    pub asset_root: String,
    pub purpose_label_commitment: String,
    pub expiry: u64,
    pub use_cap: u64,
    pub disclosure_mode: u64,
    pub authorization_secret_commitment: String,
    pub wallet_authority_commitment: String,
    pub grant_nullifier: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GrantWitnessJson {
    pub authorization_secret: String,
    pub wallet_secret: String,
    pub selected_fields: [SelectedFieldJson; MAX_SELECTED_FIELDS],
    pub selected_count: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GrantFixture {
    pub schema: String,
    pub case: String,
    pub public: GrantPublicJson,
    pub witness: GrantWitnessJson,
    pub semantic: SemanticSection,
}

impl GrantFixture {
    pub fn to_circuit(&self) -> Result<GrantCircuit> {
        let mut ids = [Fr::from(0u64); MAX_SELECTED_FIELDS];
        let mut commitments = [Fr::from(0u64); MAX_SELECTED_FIELDS];
        let mut paths = [[Fr::from(0u64); MERKLE_DEPTH]; MAX_SELECTED_FIELDS];
        let mut indices = [0u8; MAX_SELECTED_FIELDS];
        for i in 0..MAX_SELECTED_FIELDS {
            ids[i] = fr_from_string(&self.witness.selected_fields[i].field_id)?;
            commitments[i] = fr_from_string(&self.witness.selected_fields[i].commitment)?;
            paths[i] = fr_array_from_strings(&self.witness.selected_fields[i].path)?;
            indices[i] = self.witness.selected_fields[i].index;
        }
        Ok(GrantCircuit {
            authorization_id: fr_from_string(&self.public.authorization_id)?,
            buyer_public_key_commitment: fr_from_string(&self.public.buyer_public_key_commitment)?,
            request_id: fr_from_string(&self.public.request_id)?,
            asset_root: fr_from_string(&self.public.asset_root)?,
            purpose_label_commitment: fr_from_string(&self.public.purpose_label_commitment)?,
            expiry: self.public.expiry,
            use_cap: self.public.use_cap,
            disclosure_mode: self.public.disclosure_mode,
            authorization_secret_commitment: fr_from_string(
                &self.public.authorization_secret_commitment,
            )?,
            wallet_authority_commitment: fr_from_string(&self.public.wallet_authority_commitment)?,
            grant_nullifier: fr_from_string(&self.public.grant_nullifier)?,
            authorization_secret: fr_from_string(&self.witness.authorization_secret)?,
            wallet_secret: fr_from_string(&self.witness.wallet_secret)?,
            selected_field_ids: ids,
            selected_field_commitments: commitments,
            selected_paths: paths,
            selected_indices: indices,
            selected_count: self.witness.selected_count,
        })
    }

    pub fn from_circuit(case: &str, circuit: &GrantCircuit, semantic: SemanticSection) -> Self {
        Self {
            schema: crate::types::FIXTURE_SCHEMA.to_string(),
            case: case.to_string(),
            public: GrantPublicJson {
                authorization_id: fr_to_string(&circuit.authorization_id),
                buyer_public_key_commitment: fr_to_string(&circuit.buyer_public_key_commitment),
                request_id: fr_to_string(&circuit.request_id),
                asset_root: fr_to_string(&circuit.asset_root),
                purpose_label_commitment: fr_to_string(&circuit.purpose_label_commitment),
                expiry: circuit.expiry,
                use_cap: circuit.use_cap,
                disclosure_mode: circuit.disclosure_mode,
                authorization_secret_commitment: fr_to_string(
                    &circuit.authorization_secret_commitment,
                ),
                wallet_authority_commitment: fr_to_string(&circuit.wallet_authority_commitment),
                grant_nullifier: fr_to_string(&circuit.grant_nullifier),
            },
            witness: GrantWitnessJson {
                authorization_secret: fr_to_string(&circuit.authorization_secret),
                wallet_secret: fr_to_string(&circuit.wallet_secret),
                selected_fields: std::array::from_fn(|i| SelectedFieldJson {
                    field_id: fr_to_string(&circuit.selected_field_ids[i]),
                    commitment: fr_to_string(&circuit.selected_field_commitments[i]),
                    path: fr_array_to_strings(&circuit.selected_paths[i]),
                    index: circuit.selected_indices[i],
                }),
                selected_count: circuit.selected_count,
            },
            semantic,
        }
    }
}
