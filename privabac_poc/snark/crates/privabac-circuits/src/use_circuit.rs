use crate::{
    grant_circuit::{authorization_id, authorization_id_var, authorization_secret_commitment},
    hash::{domain, h_snark, h_snark_var},
    types::{fr_from_string, fr_to_string, SemanticSection},
};
use anyhow::Result;
use ark_bn254::Fr;
use ark_r1cs_std::{
    alloc::AllocVar, boolean::Boolean, cmp::CmpGadget, eq::EqGadget, fields::fp::FpVar,
    uint64::UInt64,
};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use serde::{Deserialize, Serialize};

pub const USE_PUBLIC_NAMES: [&str; 11] = [
    "authorization_id",
    "buyer_public_key_commitment",
    "purpose_label_commitment",
    "expiry",
    "use_cap",
    "disclosure_mode",
    "registry_state_digest",
    "checked_epoch",
    "use_index",
    "use_nullifier",
    "authorization_secret_commitment",
];

#[derive(Clone, Debug)]
pub struct UseCircuit {
    pub authorization_id: Fr,
    pub buyer_public_key_commitment: Fr,
    pub purpose_label_commitment: Fr,
    pub expiry: u64,
    pub use_cap: u64,
    pub disclosure_mode: u64,
    pub registry_state_digest: Fr,
    pub checked_epoch: u64,
    pub use_index: u64,
    pub use_nullifier: Fr,
    pub authorization_secret_commitment: Fr,
    pub authorization_secret: Fr,
    pub request_id: Fr,
    pub asset_root: Fr,
    pub selected_root: Fr,
    pub status_version: u64,
}

pub fn registry_state_digest(authorization_id: Fr, status_version: u64) -> Fr {
    h_snark(
        domain::REGISTRY_STATE,
        &[authorization_id, Fr::from(1u64), Fr::from(status_version)],
    )
}

pub fn use_nullifier(secret: Fr, authorization_id: Fr, use_index: u64) -> Fr {
    h_snark(
        domain::USE_NULLIFIER,
        &[secret, authorization_id, Fr::from(use_index)],
    )
}

impl UseCircuit {
    pub fn public_inputs(&self) -> Vec<Fr> {
        vec![
            self.authorization_id,
            self.buyer_public_key_commitment,
            self.purpose_label_commitment,
            Fr::from(self.expiry),
            Fr::from(self.use_cap),
            Fr::from(self.disclosure_mode),
            self.registry_state_digest,
            Fr::from(self.checked_epoch),
            Fr::from(self.use_index),
            self.use_nullifier,
            self.authorization_secret_commitment,
        ]
    }
}

impl ConstraintSynthesizer<Fr> for UseCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let auth_id = FpVar::new_input(cs.clone(), || Ok(self.authorization_id))?;
        let buyer = FpVar::new_input(cs.clone(), || Ok(self.buyer_public_key_commitment))?;
        let purpose = FpVar::new_input(cs.clone(), || Ok(self.purpose_label_commitment))?;
        let expiry_public = FpVar::new_input(cs.clone(), || Ok(Fr::from(self.expiry)))?;
        let cap_public = FpVar::new_input(cs.clone(), || Ok(Fr::from(self.use_cap)))?;
        let mode_public = FpVar::new_input(cs.clone(), || Ok(Fr::from(self.disclosure_mode)))?;
        let state_digest = FpVar::new_input(cs.clone(), || Ok(self.registry_state_digest))?;
        let checked_public = FpVar::new_input(cs.clone(), || Ok(Fr::from(self.checked_epoch)))?;
        let index_public = FpVar::new_input(cs.clone(), || Ok(Fr::from(self.use_index)))?;
        let nullifier = FpVar::new_input(cs.clone(), || Ok(self.use_nullifier))?;
        let secret_commitment =
            FpVar::new_input(cs.clone(), || Ok(self.authorization_secret_commitment))?;

        let expiry = UInt64::new_witness(cs.clone(), || Ok(self.expiry))?;
        expiry.to_fp()?.enforce_equal(&expiry_public)?;
        let cap = UInt64::new_witness(cs.clone(), || Ok(self.use_cap))?;
        cap.to_fp()?.enforce_equal(&cap_public)?;
        let checked = UInt64::new_witness(cs.clone(), || Ok(self.checked_epoch))?;
        checked.to_fp()?.enforce_equal(&checked_public)?;
        let index = UInt64::new_witness(cs.clone(), || Ok(self.use_index))?;
        index.to_fp()?.enforce_equal(&index_public)?;
        checked.is_le(&expiry)?.enforce_equal(&Boolean::TRUE)?;
        index.is_lt(&cap)?.enforce_equal(&Boolean::TRUE)?;

        let secret = FpVar::new_witness(cs.clone(), || Ok(self.authorization_secret))?;
        h_snark_var(domain::AUTH_SECRET, &[secret.clone()])?.enforce_equal(&secret_commitment)?;
        let request = FpVar::new_witness(cs.clone(), || Ok(self.request_id))?;
        let asset_root = FpVar::new_witness(cs.clone(), || Ok(self.asset_root))?;
        let selected_root = FpVar::new_witness(cs.clone(), || Ok(self.selected_root))?;
        authorization_id_var(
            buyer,
            request,
            asset_root,
            purpose,
            expiry_public,
            cap_public,
            mode_public,
            secret_commitment,
            selected_root,
        )?
        .enforce_equal(&auth_id)?;

        let status_version = UInt64::new_witness(cs.clone(), || Ok(self.status_version))?;
        h_snark_var(
            domain::REGISTRY_STATE,
            &[
                auth_id.clone(),
                FpVar::Constant(Fr::from(1u64)),
                status_version.to_fp()?,
            ],
        )?
        .enforce_equal(&state_digest)?;
        h_snark_var(domain::USE_NULLIFIER, &[secret, auth_id, index_public])?
            .enforce_equal(&nullifier)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UsePublicJson {
    pub authorization_id: String,
    pub buyer_public_key_commitment: String,
    pub purpose_label_commitment: String,
    pub expiry: u64,
    pub use_cap: u64,
    pub disclosure_mode: u64,
    pub registry_state_digest: String,
    pub checked_epoch: u64,
    pub use_index: u64,
    pub use_nullifier: String,
    pub authorization_secret_commitment: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UseWitnessJson {
    pub authorization_secret: String,
    pub request_id: String,
    pub asset_root: String,
    pub selected_root: String,
    pub status_version: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UseFixture {
    pub schema: String,
    pub case: String,
    pub public: UsePublicJson,
    pub witness: UseWitnessJson,
    pub semantic: SemanticSection,
}

impl UseFixture {
    pub fn to_circuit(&self) -> Result<UseCircuit> {
        Ok(UseCircuit {
            authorization_id: fr_from_string(&self.public.authorization_id)?,
            buyer_public_key_commitment: fr_from_string(&self.public.buyer_public_key_commitment)?,
            purpose_label_commitment: fr_from_string(&self.public.purpose_label_commitment)?,
            expiry: self.public.expiry,
            use_cap: self.public.use_cap,
            disclosure_mode: self.public.disclosure_mode,
            registry_state_digest: fr_from_string(&self.public.registry_state_digest)?,
            checked_epoch: self.public.checked_epoch,
            use_index: self.public.use_index,
            use_nullifier: fr_from_string(&self.public.use_nullifier)?,
            authorization_secret_commitment: fr_from_string(
                &self.public.authorization_secret_commitment,
            )?,
            authorization_secret: fr_from_string(&self.witness.authorization_secret)?,
            request_id: fr_from_string(&self.witness.request_id)?,
            asset_root: fr_from_string(&self.witness.asset_root)?,
            selected_root: fr_from_string(&self.witness.selected_root)?,
            status_version: self.witness.status_version,
        })
    }

    pub fn from_circuit(case: &str, circuit: &UseCircuit, semantic: SemanticSection) -> Self {
        Self {
            schema: crate::types::FIXTURE_SCHEMA.to_string(),
            case: case.to_string(),
            public: UsePublicJson {
                authorization_id: fr_to_string(&circuit.authorization_id),
                buyer_public_key_commitment: fr_to_string(&circuit.buyer_public_key_commitment),
                purpose_label_commitment: fr_to_string(&circuit.purpose_label_commitment),
                expiry: circuit.expiry,
                use_cap: circuit.use_cap,
                disclosure_mode: circuit.disclosure_mode,
                registry_state_digest: fr_to_string(&circuit.registry_state_digest),
                checked_epoch: circuit.checked_epoch,
                use_index: circuit.use_index,
                use_nullifier: fr_to_string(&circuit.use_nullifier),
                authorization_secret_commitment: fr_to_string(
                    &circuit.authorization_secret_commitment,
                ),
            },
            witness: UseWitnessJson {
                authorization_secret: fr_to_string(&circuit.authorization_secret),
                request_id: fr_to_string(&circuit.request_id),
                asset_root: fr_to_string(&circuit.asset_root),
                selected_root: fr_to_string(&circuit.selected_root),
                status_version: circuit.status_version,
            },
            semantic,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_use_circuit(
    buyer: Fr,
    purpose: Fr,
    expiry: u64,
    cap: u64,
    mode: u64,
    secret: Fr,
    request: Fr,
    asset_root: Fr,
    selected_root: Fr,
    status_version: u64,
    checked_epoch: u64,
    index: u64,
) -> UseCircuit {
    let secret_commitment = authorization_secret_commitment(secret);
    let auth_id = authorization_id(
        buyer,
        request,
        asset_root,
        purpose,
        expiry,
        cap,
        mode,
        secret_commitment,
        selected_root,
    );
    UseCircuit {
        authorization_id: auth_id,
        buyer_public_key_commitment: buyer,
        purpose_label_commitment: purpose,
        expiry,
        use_cap: cap,
        disclosure_mode: mode,
        registry_state_digest: registry_state_digest(auth_id, status_version),
        checked_epoch,
        use_index: index,
        use_nullifier: use_nullifier(secret, auth_id, index),
        authorization_secret_commitment: secret_commitment,
        authorization_secret: secret,
        request_id: request,
        asset_root,
        selected_root,
        status_version,
    }
}
