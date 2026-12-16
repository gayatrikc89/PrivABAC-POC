pub mod fixtures;
pub mod grant_circuit;
pub mod hash;
pub mod match_circuit;
pub mod merkle;
pub mod release_circuit;
pub mod types;
pub mod use_circuit;

use anyhow::{anyhow, Result};
use ark_bn254::Fr;
use ark_relations::gr1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, SynthesisError,
};
use grant_circuit::{GrantCircuit, GRANT_PUBLIC_NAMES};
use match_circuit::{MatchCircuit, MATCH_PUBLIC_NAMES};
use release_circuit::{ReleaseCircuit, RELEASE_PUBLIC_NAMES};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};
use use_circuit::{UseCircuit, USE_PUBLIC_NAMES};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitKind {
    Match,
    Grant,
    Use,
    Release,
}

impl CircuitKind {
    pub const ALL: [Self; 4] = [Self::Match, Self::Grant, Self::Use, Self::Release];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::Grant => "grant",
            Self::Use => "use",
            Self::Release => "release",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "match" | "C_match" => Ok(Self::Match),
            "grant" | "C_grant" => Ok(Self::Grant),
            "use" | "C_use" => Ok(Self::Use),
            "release" | "C_release" | "C_release_practical" => Ok(Self::Release),
            _ => Err(anyhow!("unknown circuit: {value}")),
        }
    }

    pub fn public_names(self) -> &'static [&'static str] {
        match self {
            Self::Match => &MATCH_PUBLIC_NAMES,
            Self::Grant => &GRANT_PUBLIC_NAMES,
            Self::Use => &USE_PUBLIC_NAMES,
            Self::Release => &RELEASE_PUBLIC_NAMES,
        }
    }
}

impl fmt::Display for CircuitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CircuitKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

#[derive(Clone, Debug)]
pub enum AnyCircuit {
    Match(MatchCircuit),
    Grant(GrantCircuit),
    Use(UseCircuit),
    Release(ReleaseCircuit),
}

impl AnyCircuit {
    pub fn kind(&self) -> CircuitKind {
        match self {
            Self::Match(_) => CircuitKind::Match,
            Self::Grant(_) => CircuitKind::Grant,
            Self::Use(_) => CircuitKind::Use,
            Self::Release(_) => CircuitKind::Release,
        }
    }

    pub fn public_inputs(&self) -> Vec<Fr> {
        match self {
            Self::Match(v) => v.public_inputs(),
            Self::Grant(v) => v.public_inputs(),
            Self::Use(v) => v.public_inputs(),
            Self::Release(v) => v.public_inputs(),
        }
    }
}

impl ConstraintSynthesizer<Fr> for AnyCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        match self {
            Self::Match(v) => v.generate_constraints(cs),
            Self::Grant(v) => v.generate_constraints(cs),
            Self::Use(v) => v.generate_constraints(cs),
            Self::Release(v) => v.generate_constraints(cs),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ConstraintReport {
    pub circuit: CircuitKind,
    pub constraints: usize,
    pub public_inputs: usize,
    pub satisfied: bool,
    pub unsatisfied_constraint: Option<String>,
}

pub fn inspect_circuit(circuit: AnyCircuit) -> Result<ConstraintReport> {
    let kind = circuit.kind();
    let public_inputs = circuit.public_inputs().len();
    let cs = ConstraintSystem::<Fr>::new_ref();
    circuit.generate_constraints(cs.clone())?;
    cs.finalize();
    let unsatisfied = cs.which_is_unsatisfied()?;
    Ok(ConstraintReport {
        circuit: kind,
        constraints: cs.num_constraints(),
        public_inputs,
        satisfied: unsatisfied.is_none(),
        unsatisfied_constraint: unsatisfied,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fixtures::{all_fixtures, default_valid_fixture},
        hash::{
            h_snark, sha256_limbs, POSEIDON_ALPHA, POSEIDON_CAPACITY, POSEIDON_FULL_ROUNDS,
            POSEIDON_PARTIAL_ROUNDS, POSEIDON_RATE,
        },
        match_circuit::{make_field, make_match_nullifier, predicate_commitment, MatchCircuit},
        merkle::{merkle_path, merkle_root},
    };
    use ark_bn254::Bn254;
    use ark_groth16::{prepare_verifying_key, Groth16};
    use ark_std::test_rng;

    #[test]
    fn poseidon_profile_is_fixed() {
        assert_eq!(POSEIDON_RATE, 2);
        assert_eq!(POSEIDON_CAPACITY, 1);
        assert_eq!(POSEIDON_ALPHA, 5);
        assert_eq!(POSEIDON_FULL_ROUNDS, 8);
        assert_eq!(POSEIDON_PARTIAL_ROUNDS, 57);
        assert_eq!(
            h_snark(999, &[Fr::from(1u64)]),
            "7475795091138835583631438479883420351505553069797368105736194731117606816477"
                .parse::<Fr>()
                .unwrap()
        );
    }

    #[test]
    fn sha256_digest_limbs_are_big_endian_u128_values() {
        let (hi, lo) = sha256_limbs(b"abc");
        assert_eq!(
            hi,
            "247859944228867399418143717509236138531"
                .parse::<Fr>()
                .unwrap()
        );
        assert_eq!(
            lo,
            "233961684503093977937504818427099878829"
                .parse::<Fr>()
                .unwrap()
        );
    }

    #[test]
    fn all_requested_fixtures_have_expected_satisfaction() {
        for (_, fixture) in all_fixtures() {
            let report = inspect_circuit(fixture.to_circuit().unwrap()).unwrap();
            assert_eq!(
                report.satisfied,
                fixture.expected_valid(),
                "{} / {}",
                fixture.circuit_kind(),
                fixture.case()
            );
        }
    }

    #[test]
    fn equality_and_set_membership_predicates_are_constrained() {
        let field_id = Fr::from(3u64);
        let value = 42u64;
        let blinding = Fr::from(5u64);
        let (_, leaf) = make_field(field_id, value, blinding);
        let leaves = vec![leaf];
        let root = merkle_root(&leaves);
        let path = merkle_path(&leaves, 0);
        for (template, params, set_len) in [
            (1u64, [42, 0, 0, 0, 0, 0, 0, 0], 0u64),
            (3u64, [7, 13, 42, 99, 0, 0, 0, 0], 4u64),
        ] {
            let request = Fr::from(7u64);
            let secret = Fr::from(9u64);
            let params_commitment = predicate_commitment(&params, set_len);
            let template_id = Fr::from(template);
            let profile = Fr::from(11u64);
            let epoch = Fr::from(12u64);
            let circuit = MatchCircuit {
                request_id: request,
                asset_root: root,
                predicate_template_id: template_id,
                predicate_parameters_commitment: params_commitment,
                platform_profile_id: profile,
                epoch,
                match_nullifier: make_match_nullifier(
                    secret,
                    request,
                    root,
                    template_id,
                    params_commitment,
                    profile,
                    epoch,
                ),
                field_id,
                field_value: value,
                field_blinding: blinding,
                merkle_path: path,
                merkle_index: 0,
                match_secret: secret,
                predicate_values: params,
                set_len,
            };
            assert!(
                inspect_circuit(AnyCircuit::Match(circuit))
                    .unwrap()
                    .satisfied
            );
        }
    }

    #[test]
    fn real_groth16_round_trip_and_tamper_rejection() {
        for kind in CircuitKind::ALL {
            let fixture = default_valid_fixture(kind);
            let circuit = fixture.to_circuit().unwrap();
            let inputs = circuit.public_inputs();
            let mut rng = test_rng();
            let pk = Groth16::<Bn254>::generate_random_parameters_with_reduction(
                circuit.clone(),
                &mut rng,
            )
            .unwrap();
            let proof =
                Groth16::<Bn254>::create_random_proof_with_reduction(circuit, &pk, &mut rng)
                    .unwrap();
            let pvk = prepare_verifying_key(&pk.vk);
            assert!(
                Groth16::<Bn254>::verify_proof(&pvk, &proof, &inputs).unwrap(),
                "{kind}"
            );
            for input_index in 0..inputs.len() {
                let mut tampered = inputs.clone();
                tampered[input_index] += Fr::from(1u64);
                assert!(
                    !Groth16::<Bn254>::verify_proof(&pvk, &proof, &tampered).unwrap(),
                    "{kind} public input {input_index} was not bound"
                );
            }
        }
    }
}
