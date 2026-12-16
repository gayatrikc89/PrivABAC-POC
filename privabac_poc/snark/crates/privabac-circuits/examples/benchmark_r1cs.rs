use anyhow::{ensure, Context, Result};
use ark_bn254::{Bn254, Fr};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{prepare_verifying_key, Groth16};
use ark_relations::gr1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, LinearCombination,
    SynthesisError, Variable,
};
use ark_serialize::CanonicalSerialize;
use privabac_circuits::{
    match_circuit::{make_field, make_match_nullifier, predicate_commitment, MatchCircuit},
    merkle::{merkle_path, merkle_root},
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{Cursor, Read},
    path::Path,
    sync::Arc,
    time::Instant,
};

const SEED: [u8; 32] = *b"PrivABAC-artifact-setup-seed-v1!";
type Input = Cursor<Vec<u8>>;
type Terms = Vec<(Fr, usize)>;
type Constraint = (Terms, Terms, Terms);

fn number<const N: usize>(input: &mut Input) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn u32(input: &mut Input) -> Result<usize> {
    Ok(u32::from_le_bytes(number(input)?) as usize)
}

fn section(input: &mut Input, kind: u32) -> Result<()> {
    input.set_position(8);
    let count = u32(input)?;
    for _ in 0..count {
        let id = u32(input)?;
        let size = u64::from_le_bytes(number(input)?);
        let end = input
            .position()
            .checked_add(size)
            .context("section size overflow")?;
        ensure!(end <= input.get_ref().len() as u64, "truncated section");
        if id == kind as usize {
            return Ok(());
        }
        input.set_position(end);
    }
    anyhow::bail!("missing section {kind}")
}

fn open(path: &Path, magic: &[u8; 4], version: usize) -> Result<Input> {
    let mut input = Cursor::new(fs::read(path)?);
    ensure!(&number::<4>(&mut input)? == magic, "incorrect file magic");
    ensure!(u32(&mut input)? == version, "unsupported version");
    Ok(input)
}

fn field_header(input: &mut Input) -> Result<()> {
    ensure!(u32(input)? == 32, "expected 32-byte field");
    ensure!(
        number::<32>(input)?.as_slice() == Fr::MODULUS.to_bytes_le(),
        "expected BN254"
    );
    Ok(())
}

fn field(input: &mut Input) -> Result<Fr> {
    let bytes = number::<32>(input)?;
    let x = Fr::from_le_bytes_mod_order(&bytes);
    ensure!(
        x.into_bigint().to_bytes_le() == bytes,
        "noncanonical field element"
    );
    Ok(x)
}

fn terms(input: &mut Input, wires: usize) -> Result<Terms> {
    let n = u32(input)?;
    ensure!(n <= wires, "too many terms");
    (0..n)
        .map(|_| {
            let wire = u32(input)?;
            ensure!(wire < wires, "wire outside header range");
            Ok((field(input)?, wire))
        })
        .collect()
}

#[derive(Clone)]
struct Imported {
    constraints: Arc<Vec<Constraint>>,
    witnesses: Arc<Vec<Fr>>,
    public: usize,
}

impl Imported {
    fn read(r1cs: &Path, wtns: &Path) -> Result<Self> {
        let mut input = open(r1cs, b"r1cs", 1)?;
        section(&mut input, 1)?;
        field_header(&mut input)?;
        let wires = u32(&mut input)?;
        let public = u32(&mut input)? + u32(&mut input)?;
        ensure!(public < wires, "invalid public wire count");
        let _private_inputs = u32(&mut input)?;
        let _labels = number::<8>(&mut input)?;
        let n = u32(&mut input)?;
        section(&mut input, 2)?;
        let constraints = (0..n)
            .map(|_| {
                Ok((
                    terms(&mut input, wires)?,
                    terms(&mut input, wires)?,
                    terms(&mut input, wires)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut witness = open(wtns, b"wtns", 2)?;
        section(&mut witness, 1)?;
        field_header(&mut witness)?;
        ensure!(
            u32(&mut witness)? == wires,
            "witness length disagrees with R1CS"
        );
        section(&mut witness, 2)?;
        let witnesses = (0..wires)
            .map(|_| field(&mut witness))
            .collect::<Result<Vec<_>>>()?;
        ensure!(witnesses[0] == Fr::from(1), "wire zero must be one");
        Ok(Self {
            constraints: Arc::new(constraints),
            witnesses: Arc::new(witnesses),
            public,
        })
    }

    fn inputs(&self) -> &[Fr] {
        &self.witnesses[1..1 + self.public]
    }
}

impl ConstraintSynthesizer<Fr> for Imported {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let mut variables = vec![Variable::One];
        for (wire, &value) in self.witnesses.iter().enumerate().skip(1) {
            let variable = if wire <= self.public {
                cs.new_input_variable(|| Ok(value))?
            } else {
                cs.new_witness_variable(|| Ok(value))?
            };
            variables.push(variable);
        }
        let lc = |terms: &Terms| {
            LinearCombination(
                terms
                    .iter()
                    .map(|&(coefficient, wire)| (coefficient, variables[wire]))
                    .collect(),
            )
        };
        for (a, b, c) in self.constraints.iter() {
            cs.enforce_r1cs_constraint(|| lc(a), || lc(b), || lc(c))?;
        }
        Ok(())
    }
}

fn assert_satisfied(circuit: impl ConstraintSynthesizer<Fr>, expected: bool) -> Result<usize> {
    let cs = ConstraintSystem::new_ref();
    circuit.generate_constraints(cs.clone())?;
    ensure!(cs.is_satisfied()? == expected, "unexpected relation result");
    Ok(cs.num_constraints())
}

fn bench<C: ConstraintSynthesizer<Fr> + Clone>(
    label: &str,
    circuit: C,
    inputs: &[Fr],
    constraints: usize,
    n: usize,
) -> Result<Value> {
    let mut rng = ChaCha20Rng::from_seed(SEED);
    let pk =
        Groth16::<Bn254>::generate_random_parameters_with_reduction(circuit.clone(), &mut rng)?;
    let pvk = prepare_verifying_key(&pk.vk);
    let mut samples = Vec::with_capacity(n);
    let mut proof_bytes = 0;
    for iteration in 0..=n {
        let before = Instant::now();
        let proof =
            Groth16::<Bn254>::create_random_proof_with_reduction(circuit.clone(), &pk, &mut rng)?;
        let prove_ms = before.elapsed().as_secs_f64() * 1000.0;
        let before = Instant::now();
        ensure!(
            Groth16::<Bn254>::verify_proof(&pvk, &proof, inputs)?,
            "verification failed"
        );
        let verify_ms = before.elapsed().as_secs_f64() * 1000.0;
        if iteration > 0 {
            samples.push(json!({"prove_ms": prove_ms, "verify_ms": verify_ms}));
        }
        let mut compressed = Vec::new();
        proof.serialize_compressed(&mut compressed)?;
        proof_bytes = compressed.len();
    }
    Ok(json!({
        "name": label, "constraints": constraints, "public_inputs": inputs.len(),
        "proof_bytes": proof_bytes, "warmup": 1, "iterations": n, "samples": samples,
        "backend": "arkworks 0.6.0 Groth16 / BN254"
    }))
}

fn match_case(role: u64, department: u64, authorized: u64) -> MatchCircuit {
    let value = (role << 16) | (department << 8) | authorized;
    let target = (1 << 16) | (2 << 8) | 1;
    let f = Fr::from(101);
    let r = Fr::from(44001);
    let (_, leaf) = make_field(f, value, r);
    let siblings = merkle_path(&[leaf], 0);
    let root = merkle_root(&[leaf]);
    let mut parameters = [0; 8];
    parameters[0] = target;
    let commitment = predicate_commitment(&parameters, 0);
    let request = Fr::from(66001);
    let profile = Fr::from(121001);
    let epoch = Fr::from(1765334400u64);
    let secret = Fr::from(111001);
    let template = Fr::from(1);
    let nullifier =
        make_match_nullifier(secret, request, root, template, commitment, profile, epoch);
    MatchCircuit {
        request_id: request,
        asset_root: root,
        predicate_template_id: template,
        predicate_parameters_commitment: commitment,
        platform_profile_id: profile,
        epoch,
        match_nullifier: nullifier,
        field_id: f,
        field_value: value,
        field_blinding: r,
        merkle_path: siblings,
        merkle_index: 0,
        match_secret: secret,
        predicate_values: parameters,
        set_len: 0,
    }
}

fn cohort(root: &Path, n: usize) -> Result<Value> {
    let circuit_path = root.join("access.r1cs");
    let mut cases = Vec::new();
    for r in 0..=1 {
        for d in 1..=2 {
            for a in 0..=1 {
                let expected = (r, d, a) == (1, 2, 1);
                let imported =
                    Imported::read(&circuit_path, &root.join(format!("{r}{d}{a}.wtns")))?;
                ensure!(
                    imported.inputs() == [Fr::from(u64::from(expected))],
                    "unexpected ZK-EHR decision"
                );
                assert_satisfied(imported, true)?;
                assert_satisfied(match_case(r, d, a), expected)?;
                cases.push(json!({"role":r,"department":d,"authorized":a,"allow":expected}));
            }
        }
    }
    let own = match_case(1, 2, 1);
    let own_inputs = own.public_inputs();
    let count = assert_satisfied(own.clone(), true)?;
    let external = Imported::read(&circuit_path, &root.join("121.wtns"))?;
    let external_inputs = external.inputs().to_vec();
    let external_count = assert_satisfied(external.clone(), true)?;
    Ok(json!({"cases":cases, "circuits":[
        bench("PrivABAC C_match", own, &own_inputs, count, n)?,
        bench("ZK-EHR AccessControl", external, &external_inputs, external_count, n)?
    ]}))
}

fn main() -> Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    ensure!(
        args.len() == 3 || args.len() == 4,
        "usage: benchmark_r1cs cohort DIR N | NAME R1CS WTNS N"
    );
    let n: usize = args.last().context("iteration count")?.parse()?;
    ensure!(n > 0, "positive iteration count required");
    let data = if args[0] == "cohort" && args.len() == 3 {
        cohort(Path::new(&args[1]), n)?
    } else {
        ensure!(args.len() == 4, "an R1CS and witness are required");
        let imported = Imported::read(Path::new(&args[1]), Path::new(&args[2]))?;
        let inputs = imported.inputs().to_vec();
        let count = assert_satisfied(imported.clone(), true)?;
        bench(&args[0], imported, &inputs, count, n)?
    };
    println!("{}", serde_json::to_string_pretty(&data)?);
    Ok(())
}
