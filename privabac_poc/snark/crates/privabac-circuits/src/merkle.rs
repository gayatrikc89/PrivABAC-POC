use crate::hash::{domain, h_snark, h_snark_var};
use ark_bn254::Fr;
use ark_r1cs_std::{
    alloc::AllocVar, boolean::Boolean, fields::fp::FpVar, select::CondSelectGadget, uint8::UInt8,
};
use ark_relations::gr1cs::{ConstraintSystemRef, SynthesisError};

pub const MERKLE_DEPTH: usize = 8;
pub const MERKLE_LEAVES: usize = 1 << MERKLE_DEPTH;

pub fn field_commitment(field_id: Fr, value: Fr, blinding: Fr) -> Fr {
    h_snark(domain::FIELD_COMMITMENT, &[field_id, value, blinding])
}

pub fn field_leaf(field_id: Fr, commitment: Fr) -> Fr {
    h_snark(domain::FIELD_LEAF, &[field_id, commitment])
}

pub fn merkle_root(leaves: &[Fr]) -> Fr {
    assert!(leaves.len() <= MERKLE_LEAVES);
    let mut layer = vec![Fr::from(0u64); MERKLE_LEAVES];
    layer[..leaves.len()].copy_from_slice(leaves);
    for _ in 0..MERKLE_DEPTH {
        layer = layer
            .chunks_exact(2)
            .map(|pair| h_snark(domain::MERKLE_NODE, pair))
            .collect();
    }
    layer[0]
}

pub fn merkle_path(leaves: &[Fr], index: usize) -> [Fr; MERKLE_DEPTH] {
    assert!(leaves.len() <= MERKLE_LEAVES);
    assert!(index < MERKLE_LEAVES);
    let mut layer = vec![Fr::from(0u64); MERKLE_LEAVES];
    layer[..leaves.len()].copy_from_slice(leaves);
    let mut cursor = index;
    let mut path = [Fr::from(0u64); MERKLE_DEPTH];
    for sibling in &mut path {
        *sibling = layer[cursor ^ 1];
        layer = layer
            .chunks_exact(2)
            .map(|pair| h_snark(domain::MERKLE_NODE, pair))
            .collect();
        cursor >>= 1;
    }
    path
}

pub fn compute_root_var(
    cs: ConstraintSystemRef<Fr>,
    leaf: FpVar<Fr>,
    path: &[Fr; MERKLE_DEPTH],
    index: u8,
) -> Result<FpVar<Fr>, SynthesisError> {
    let index_var = UInt8::new_witness(cs.clone(), || Ok(index))?;
    let bits: &[Boolean<Fr>] = &index_var.bits;
    let mut current = leaf;
    for (level, sibling) in path.iter().enumerate() {
        let sibling_var = FpVar::new_witness(cs.clone(), || Ok(*sibling))?;
        let left = FpVar::conditionally_select(&bits[level], &sibling_var, &current)?;
        let right = FpVar::conditionally_select(&bits[level], &current, &sibling_var)?;
        current = h_snark_var(domain::MERKLE_NODE, &[left, right])?;
    }
    Ok(current)
}
