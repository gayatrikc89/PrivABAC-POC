use ark_bn254::Fr;
use ark_crypto_primitives::{
    crh::{
        poseidon::{
            constraints::{CRHGadget, CRHParametersVar},
            CRH,
        },
        CRHScheme, CRHSchemeGadget,
    },
    sponge::poseidon::{find_poseidon_ark_and_mds, PoseidonConfig},
};
use ark_ff::{PrimeField, Zero};
use ark_r1cs_std::fields::fp::FpVar;
use ark_relations::gr1cs::SynthesisError;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

pub const POSEIDON_RATE: usize = 2;
pub const POSEIDON_CAPACITY: usize = 1;
pub const POSEIDON_ALPHA: u64 = 5;
pub const POSEIDON_FULL_ROUNDS: usize = 8;
pub const POSEIDON_PARTIAL_ROUNDS: usize = 57;

pub mod domain {
    pub const FIELD_COMMITMENT: u64 = 1;
    pub const FIELD_LEAF: u64 = 2;
    pub const MERKLE_NODE: u64 = 3;
    pub const PREDICATE_PARAMS: u64 = 4;
    pub const MATCH_NULLIFIER: u64 = 5;
    pub const AUTH_SECRET: u64 = 6;
    pub const WALLET_AUTHORITY: u64 = 7;
    pub const SELECTED_ROOT: u64 = 8;
    pub const AUTHORIZATION_ID: u64 = 9;
    pub const GRANT_NULLIFIER: u64 = 10;
    pub const USE_NULLIFIER: u64 = 11;
    pub const REGISTRY_STATE: u64 = 12;
    pub const DEK_COMMITMENT: u64 = 13;
    pub const EXTERNAL_DIGEST: u64 = 14;
    pub const RELEASE_PACKAGE: u64 = 15;
}

pub fn poseidon_config() -> &'static PoseidonConfig<Fr> {
    static CONFIG: OnceLock<PoseidonConfig<Fr>> = OnceLock::new();
    CONFIG.get_or_init(|| {
        let (ark, mds) = find_poseidon_ark_and_mds::<Fr>(
            Fr::MODULUS_BIT_SIZE as u64,
            POSEIDON_RATE,
            POSEIDON_FULL_ROUNDS as u64,
            POSEIDON_PARTIAL_ROUNDS as u64,
            0,
        );
        PoseidonConfig::new(
            POSEIDON_FULL_ROUNDS,
            POSEIDON_PARTIAL_ROUNDS,
            POSEIDON_ALPHA,
            mds,
            ark,
            POSEIDON_RATE,
            POSEIDON_CAPACITY,
        )
    })
}

pub fn h_snark(domain: u64, inputs: &[Fr]) -> Fr {
    let mut prefixed = Vec::with_capacity(inputs.len() + 2);
    prefixed.push(Fr::from(domain));
    prefixed.push(Fr::from(inputs.len() as u64));
    prefixed.extend_from_slice(inputs);
    CRH::<Fr>::evaluate(poseidon_config(), prefixed).expect("fixed Poseidon parameters")
}

pub fn h_snark_var(domain: u64, inputs: &[FpVar<Fr>]) -> Result<FpVar<Fr>, SynthesisError> {
    let mut prefixed = Vec::with_capacity(inputs.len() + 2);
    prefixed.push(FpVar::Constant(Fr::from(domain)));
    prefixed.push(FpVar::Constant(Fr::from(inputs.len() as u64)));
    prefixed.extend_from_slice(inputs);
    let parameters = CRHParametersVar {
        parameters: poseidon_config().clone(),
    };
    CRHGadget::<Fr>::evaluate(&parameters, &prefixed)
}

pub fn sha256_limbs(bytes: &[u8]) -> (Fr, Fr) {
    let digest = Sha256::digest(bytes);
    let hi = u128::from_be_bytes(digest[0..16].try_into().expect("slice length"));
    let lo = u128::from_be_bytes(digest[16..32].try_into().expect("slice length"));
    (Fr::from(hi), Fr::from(lo))
}

pub fn digest_binding(bytes: &[u8]) -> Fr {
    let (hi, lo) = sha256_limbs(bytes);
    h_snark(domain::EXTERNAL_DIGEST, &[hi, lo])
}

pub fn empty_fr_array<const N: usize>() -> [Fr; N] {
    [Fr::zero(); N]
}
