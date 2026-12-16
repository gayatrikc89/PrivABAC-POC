use crate::{
    hash::{domain, h_snark, h_snark_var},
    merkle::{compute_root_var, field_commitment, field_leaf, MERKLE_DEPTH},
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

pub const MATCH_PUBLIC_NAMES: [&str; 7] = [
    "request_id",
    "asset_root",
    "predicate_template_id",
    "predicate_parameters_commitment",
    "platform_profile_id",
    "epoch",
    "match_nullifier",
];

#[derive(Clone, Debug)]
pub struct MatchCircuit {
    pub request_id: Fr,
    pub asset_root: Fr,
    pub predicate_template_id: Fr,
    pub predicate_parameters_commitment: Fr,
    pub platform_profile_id: Fr,
    pub epoch: Fr,
    pub match_nullifier: Fr,
    pub field_id: Fr,
    pub field_value: u64,
    pub field_blinding: Fr,
    pub merkle_path: [Fr; MERKLE_DEPTH],
    pub merkle_index: u8,
    pub match_secret: Fr,
    pub predicate_values: [u64; 8],
    pub set_len: u64,
}

impl MatchCircuit {
    pub fn public_inputs(&self) -> Vec<Fr> {
        vec![
            self.request_id,
            self.asset_root,
            self.predicate_template_id,
            self.predicate_parameters_commitment,
            self.platform_profile_id,
            self.epoch,
            self.match_nullifier,
        ]
    }
}

impl ConstraintSynthesizer<Fr> for MatchCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let request = FpVar::new_input(cs.clone(), || Ok(self.request_id))?;
        let asset_root = FpVar::new_input(cs.clone(), || Ok(self.asset_root))?;
        let template = FpVar::new_input(cs.clone(), || Ok(self.predicate_template_id))?;
        let params_commitment =
            FpVar::new_input(cs.clone(), || Ok(self.predicate_parameters_commitment))?;
        let profile = FpVar::new_input(cs.clone(), || Ok(self.platform_profile_id))?;
        let epoch = FpVar::new_input(cs.clone(), || Ok(self.epoch))?;
        let nullifier = FpVar::new_input(cs.clone(), || Ok(self.match_nullifier))?;

        let field_id = FpVar::new_witness(cs.clone(), || Ok(self.field_id))?;
        let value = UInt64::new_witness(cs.clone(), || Ok(self.field_value))?;
        let value_fp = value.to_fp()?;
        let blinding = FpVar::new_witness(cs.clone(), || Ok(self.field_blinding))?;
        let commitment = h_snark_var(
            domain::FIELD_COMMITMENT,
            &[field_id.clone(), value_fp.clone(), blinding],
        )?;
        let leaf = h_snark_var(domain::FIELD_LEAF, &[field_id, commitment])?;
        let computed_root =
            compute_root_var(cs.clone(), leaf, &self.merkle_path, self.merkle_index)?;
        computed_root.enforce_equal(&asset_root)?;

        let mut predicate_vars = Vec::with_capacity(8);
        let mut predicate_fps = Vec::with_capacity(8);
        for item in self.predicate_values {
            let item_var = UInt64::new_witness(cs.clone(), || Ok(item))?;
            predicate_fps.push(item_var.to_fp()?);
            predicate_vars.push(item_var);
        }
        let set_len = UInt64::new_witness(cs.clone(), || Ok(self.set_len))?;
        set_len
            .is_le(&UInt64::constant(8))?
            .enforce_equal(&Boolean::TRUE)?;
        let mut parameter_hash_inputs = predicate_fps.clone();
        parameter_hash_inputs.push(set_len.to_fp()?);
        h_snark_var(domain::PREDICATE_PARAMS, &parameter_hash_inputs)?
            .enforce_equal(&params_commitment)?;

        let is_equality = template.is_eq(&FpVar::Constant(Fr::from(1u64)))?;
        let is_range = template.is_eq(&FpVar::Constant(Fr::from(2u64)))?;
        let is_set = template.is_eq(&FpVar::Constant(Fr::from(3u64)))?;
        (is_equality.clone() | &is_range | &is_set).enforce_equal(&Boolean::TRUE)?;

        let equality_result = value.is_eq(&predicate_vars[0])?;
        let range_result = predicate_vars[0].is_le(&value)? & value.is_le(&predicate_vars[1])?;
        let mut set_result = Boolean::FALSE;
        for (index, candidate) in predicate_vars.iter().enumerate() {
            let active = UInt64::constant(index as u64).is_lt(&set_len)?;
            set_result |= active & value.is_eq(candidate)?;
        }
        let predicate_result =
            (is_equality & equality_result) | (is_range & range_result) | (is_set & set_result);
        predicate_result.enforce_equal(&Boolean::TRUE)?;

        let match_secret = FpVar::new_witness(cs, || Ok(self.match_secret))?;
        h_snark_var(
            domain::MATCH_NULLIFIER,
            &[
                match_secret,
                request,
                asset_root,
                template,
                params_commitment,
                profile,
                epoch,
            ],
        )?
        .enforce_equal(&nullifier)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MatchPublicJson {
    pub request_id: String,
    pub asset_root: String,
    pub predicate_template_id: String,
    pub predicate_parameters_commitment: String,
    pub platform_profile_id: String,
    pub epoch: String,
    pub match_nullifier: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MatchWitnessJson {
    pub field_id: String,
    pub field_value: u64,
    pub field_blinding: String,
    pub merkle_path: [String; MERKLE_DEPTH],
    pub merkle_index: u8,
    pub match_secret: String,
    pub predicate_values: [u64; 8],
    pub set_len: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MatchFixture {
    pub schema: String,
    pub case: String,
    pub public: MatchPublicJson,
    pub witness: MatchWitnessJson,
    pub semantic: SemanticSection,
}

impl MatchFixture {
    pub fn to_circuit(&self) -> Result<MatchCircuit> {
        Ok(MatchCircuit {
            request_id: fr_from_string(&self.public.request_id)?,
            asset_root: fr_from_string(&self.public.asset_root)?,
            predicate_template_id: fr_from_string(&self.public.predicate_template_id)?,
            predicate_parameters_commitment: fr_from_string(
                &self.public.predicate_parameters_commitment,
            )?,
            platform_profile_id: fr_from_string(&self.public.platform_profile_id)?,
            epoch: fr_from_string(&self.public.epoch)?,
            match_nullifier: fr_from_string(&self.public.match_nullifier)?,
            field_id: fr_from_string(&self.witness.field_id)?,
            field_value: self.witness.field_value,
            field_blinding: fr_from_string(&self.witness.field_blinding)?,
            merkle_path: fr_array_from_strings(&self.witness.merkle_path)?,
            merkle_index: self.witness.merkle_index,
            match_secret: fr_from_string(&self.witness.match_secret)?,
            predicate_values: self.witness.predicate_values,
            set_len: self.witness.set_len,
        })
    }

    pub fn from_circuit(case: &str, circuit: &MatchCircuit, semantic: SemanticSection) -> Self {
        Self {
            schema: crate::types::FIXTURE_SCHEMA.to_string(),
            case: case.to_string(),
            public: MatchPublicJson {
                request_id: fr_to_string(&circuit.request_id),
                asset_root: fr_to_string(&circuit.asset_root),
                predicate_template_id: fr_to_string(&circuit.predicate_template_id),
                predicate_parameters_commitment: fr_to_string(
                    &circuit.predicate_parameters_commitment,
                ),
                platform_profile_id: fr_to_string(&circuit.platform_profile_id),
                epoch: fr_to_string(&circuit.epoch),
                match_nullifier: fr_to_string(&circuit.match_nullifier),
            },
            witness: MatchWitnessJson {
                field_id: fr_to_string(&circuit.field_id),
                field_value: circuit.field_value,
                field_blinding: fr_to_string(&circuit.field_blinding),
                merkle_path: fr_array_to_strings(&circuit.merkle_path),
                merkle_index: circuit.merkle_index,
                match_secret: fr_to_string(&circuit.match_secret),
                predicate_values: circuit.predicate_values,
                set_len: circuit.set_len,
            },
            semantic,
        }
    }
}

pub fn predicate_commitment(values: &[u64; 8], set_len: u64) -> Fr {
    let mut fields = values.iter().copied().map(Fr::from).collect::<Vec<_>>();
    fields.push(Fr::from(set_len));
    h_snark(domain::PREDICATE_PARAMS, &fields)
}

#[allow(clippy::too_many_arguments)]
pub fn make_match_nullifier(
    secret: Fr,
    request: Fr,
    asset_root: Fr,
    template: Fr,
    params_commitment: Fr,
    profile: Fr,
    epoch: Fr,
) -> Fr {
    h_snark(
        domain::MATCH_NULLIFIER,
        &[
            secret,
            request,
            asset_root,
            template,
            params_commitment,
            profile,
            epoch,
        ],
    )
}

pub fn make_field(field_id: Fr, value: u64, blinding: Fr) -> (Fr, Fr) {
    let commitment = field_commitment(field_id, Fr::from(value), blinding);
    (commitment, field_leaf(field_id, commitment))
}
