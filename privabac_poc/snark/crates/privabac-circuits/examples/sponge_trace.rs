use ark_bn254::Fr;
use ark_crypto_primitives::sponge::{
    poseidon::{PoseidonSponge, PoseidonConfig},
    CryptographicSponge, FieldBasedCryptographicSponge,
};
use privabac_circuits::hash::poseidon_config;

fn main() {
    let cfg: &PoseidonConfig<Fr> = poseidon_config();
    for (label, input) in [
        ("len3", vec![Fr::from(999u64), Fr::from(1u64), Fr::from(1u64)]),
        ("len4", vec![Fr::from(999u64), Fr::from(2u64), Fr::from(1u64), Fr::from(2u64)]),
    ] {
        let mut s = PoseidonSponge::new(cfg);
        s.absorb(&input);
        println!("{label} after absorb: {:?} mode {:?}", s.state, s.mode);
        let out = s.squeeze_native_field_elements(1);
        println!("{label} out: {:?}", out);
    }
}
