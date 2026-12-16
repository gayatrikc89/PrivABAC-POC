//! Dump the exact arkworks Poseidon profile used by the circuits, plus known-answer
//! tests, so an independent backend (Circom) can reproduce the same hash bit-for-bit.

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use privabac_circuits::hash::{h_snark, poseidon_config, POSEIDON_RATE};
use serde_json::json;

fn dec(f: &Fr) -> String {
    f.into_bigint().to_string()
}

fn main() {
    let cfg = poseidon_config();
    let ark: Vec<Vec<String>> = cfg.ark.iter().map(|r| r.iter().map(dec).collect()).collect();
    let mds: Vec<Vec<String>> = cfg.mds.iter().map(|r| r.iter().map(dec).collect()).collect();

    let kats = [
        (999u64, vec![1u64]),
        (999u64, vec![1, 2]),
        (1u64, vec![7, 11]),
        (14u64, vec![123456789, 987654321]),
    ];
    let kat_json: Vec<_> = kats
        .iter()
        .map(|(d, xs)| {
            let inputs: Vec<Fr> = xs.iter().map(|x| Fr::from(*x)).collect();
            json!({
                "domain": d,
                "inputs": xs,
                "output": dec(&h_snark(*d, &inputs)),
            })
        })
        .collect();

    let doc = json!({
        "field": "bn254_fr",
        "modulus": Fr::MODULUS.to_string(),
        "full_rounds": cfg.full_rounds,
        "partial_rounds": cfg.partial_rounds,
        "alpha": cfg.alpha,
        "rate": POSEIDON_RATE,
        "capacity": cfg.capacity,
        "ark": ark,
        "mds": mds,
        "kats": kat_json,
    });
    println!("{}", serde_json::to_string_pretty(&doc).unwrap());
}
