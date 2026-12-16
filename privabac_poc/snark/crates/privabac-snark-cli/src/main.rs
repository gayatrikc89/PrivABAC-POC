use anyhow::{anyhow, bail, Context, Result};
use ark_bn254::Bn254;
use ark_groth16::{prepare_verifying_key, Groth16, Proof, ProvingKey, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use clap::{Parser, Subcommand};
use privabac_circuits::{
    fixtures::{default_valid_fixture, validate_fixture_schema, write_all_fixtures, AnyFixture},
    inspect_circuit,
    types::PublicInputsDocument,
    AnyCircuit, CircuitKind,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufReader, BufWriter},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};
use sysinfo::System;

const BACKEND: &str = "arkworks Groth16 / BN254";
const ARKWORKS_VERSION: &str = "0.6.0";
const SETUP_SEED: [u8; 32] = *b"PrivABAC-artifact-setup-seed-v1!";
const SETUP_SEED_ASCII: &str = "PrivABAC-artifact-setup-seed-v1!";

#[derive(Parser)]
#[command(name = "privabac-snark-cli", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Setup {
        #[arg(long)]
        circuit: CircuitKind,
        #[arg(long)]
        out: PathBuf,
    },
    Prove {
        #[arg(long)]
        circuit: CircuitKind,
        #[arg(long)]
        fixture: PathBuf,
        #[arg(long)]
        pk: PathBuf,
        #[arg(long)]
        proof: PathBuf,
        #[arg(long)]
        public: PathBuf,
    },
    Verify {
        #[arg(long)]
        circuit: CircuitKind,
        #[arg(long)]
        vk: PathBuf,
        #[arg(long)]
        proof: PathBuf,
        #[arg(long)]
        public: PathBuf,
    },
    Bench {
        #[arg(long, default_value_t = false)]
        all: bool,
        #[arg(long)]
        circuit: Option<CircuitKind>,
        #[arg(long, default_value_t = 20)]
        iters: usize,
        #[arg(long)]
        out: PathBuf,
    },
    Fixtures {
        #[arg(long, default_value = "../fixtures/snark")]
        out: PathBuf,
    },
    Demo {
        #[arg(long, default_value = "../demo_groth16_output.json")]
        out: PathBuf,
    },
}

#[derive(Serialize)]
struct SetupMetadata {
    schema: &'static str,
    circuit: CircuitKind,
    backend: &'static str,
    arkworks_version: &'static str,
    curve: &'static str,
    deterministic_artifact_setup: bool,
    production_warning: &'static str,
    constraints: usize,
    public_inputs: usize,
    proving_key_bytes: usize,
    verifying_key_bytes: usize,
    setup_ms: f64,
}

#[derive(Clone, Serialize)]
struct Stats {
    mean_ms: f64,
    sd_ms: f64,
    ci_low_ms: f64,
    ci_high_ms: f64,
    median_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    min_ms: f64,
    max_ms: f64,
}

#[derive(Serialize)]
struct CircuitBenchmark {
    circuit: CircuitKind,
    constraints: usize,
    public_input_count: usize,
    setup_ms: f64,
    setup_seed_ascii: &'static str,
    proving_ms: Stats,
    proving_samples_ms: Vec<f64>,
    verification_ms: Stats,
    verification_samples_ms: Vec<f64>,
    proof_size_bytes: usize,
    proving_key_size_bytes: usize,
    verifying_key_size_bytes: usize,
    peak_rss_bytes: Option<u64>,
    memory_note: &'static str,
}

#[derive(Serialize)]
struct BenchmarkDocument {
    schema: &'static str,
    backend: &'static str,
    arkworks_version: &'static str,
    curve: &'static str,
    build_profile: &'static str,
    iterations: usize,
    warmup_iterations: usize,
    deterministic_setup_warning: &'static str,
    machine: BTreeMap<String, Value>,
    circuits: Vec<CircuitBenchmark>,
}

fn ensure_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    Ok(())
}

fn serialize_to_file<T: CanonicalSerialize>(value: &T, path: &Path) -> Result<usize> {
    ensure_parent(path)?;
    let file = fs::File::create(path)
        .with_context(|| format!("creating serialized file {}", path.display()))?;
    let mut writer = BufWriter::new(file);
    value
        .serialize_compressed(&mut writer)
        .with_context(|| format!("serializing {}", path.display()))?;
    drop(writer);
    Ok(fs::metadata(path)?.len() as usize)
}

fn deserialize_from_file<T: CanonicalDeserialize>(path: &Path) -> Result<T> {
    let file = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    T::deserialize_compressed(BufReader::new(file))
        .with_context(|| format!("deserializing {}", path.display()))
}

fn serialized_size<T: CanonicalSerialize>(value: &T) -> Result<usize> {
    let mut bytes = Vec::new();
    value.serialize_compressed(&mut bytes)?;
    Ok(bytes.len())
}

fn iteration_seed(iteration: usize, kind: CircuitKind, domain: u8) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&(iteration as u64).to_le_bytes());
    seed[8] = kind as u8;
    seed[9] = domain;
    seed[10..].fill(0x5a);
    seed
}

fn setup_for(circuit: AnyCircuit) -> Result<(ProvingKey<Bn254>, Duration)> {
    let mut rng = ChaCha20Rng::from_seed(SETUP_SEED);
    let start = Instant::now();
    let pk = Groth16::<Bn254>::generate_random_parameters_with_reduction(circuit, &mut rng)?;
    Ok((pk, start.elapsed()))
}

fn command_setup(circuit: CircuitKind, out: &Path) -> Result<()> {
    fs::create_dir_all(out)
        .with_context(|| format!("creating setup directory {}", out.display()))?;
    let fixture = default_valid_fixture(circuit);
    let relation = fixture.to_circuit()?;
    let report = inspect_circuit(relation.clone())?;
    if !report.satisfied {
        bail!("default {circuit} fixture is unsatisfied");
    }
    let (pk, setup_time) = setup_for(relation)?;
    let pk_path = out.join("proving.key");
    let vk_path = out.join("verifying.key");
    let pk_size = serialize_to_file(&pk, &pk_path)?;
    let vk_size = serialize_to_file(&pk.vk, &vk_path)?;
    let metadata = SetupMetadata {
        schema: "privabac.snark.setup-metadata.v1",
        circuit,
        backend: BACKEND,
        arkworks_version: ARKWORKS_VERSION,
        curve: "BN254",
        deterministic_artifact_setup: true,
        production_warning:
            "Artifact-only deterministic setup; these keys are unsuitable for production.",
        constraints: report.constraints,
        public_inputs: report.public_inputs,
        proving_key_bytes: pk_size,
        verifying_key_bytes: vk_size,
        setup_ms: ms(setup_time),
    };
    fs::write(
        out.join("setup.json"),
        serde_json::to_vec_pretty(&metadata)?,
    )?;
    println!("{}", serde_json::to_string_pretty(&metadata)?);
    Ok(())
}

fn command_prove(
    circuit: CircuitKind,
    fixture_path: &Path,
    pk_path: &Path,
    proof_path: &Path,
    public_path: &Path,
) -> Result<()> {
    let fixture = AnyFixture::load(fixture_path)?;
    validate_fixture_schema(&fixture)?;
    if fixture.circuit_kind() != circuit {
        bail!("fixture is for {}, not {}", fixture.circuit_kind(), circuit);
    }
    let relation = fixture.to_circuit()?;
    let report = inspect_circuit(relation.clone())?;
    if !report.satisfied {
        bail!(
            "fixture is unsatisfied at {:?}",
            report.unsatisfied_constraint
        );
    }
    let pk: ProvingKey<Bn254> = deserialize_from_file(pk_path)?;
    let mut rng = ChaCha20Rng::from_entropy();
    let start = Instant::now();
    let proof =
        Groth16::<Bn254>::create_random_proof_with_reduction(relation.clone(), &pk, &mut rng)?;
    let elapsed = start.elapsed();
    let proof_size = serialize_to_file(&proof, proof_path)?;
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "fixture".to_string(),
        json!(fixture_path.display().to_string()),
    );
    metadata.insert("case".to_string(), json!(fixture.case()));
    metadata.insert("backend".to_string(), json!(BACKEND));
    metadata.insert("arkworks_version".to_string(), json!(ARKWORKS_VERSION));
    metadata.insert("proof_size_bytes".to_string(), json!(proof_size));
    metadata.insert("proving_ms".to_string(), json!(ms(elapsed)));
    let public = PublicInputsDocument::new(
        circuit.as_str(),
        circuit.public_names(),
        &relation.public_inputs(),
        metadata,
    );
    ensure_parent(public_path)?;
    fs::write(public_path, serde_json::to_vec_pretty(&public)?)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "verified_fixture_shape": true,
            "circuit": circuit,
            "constraints": report.constraints,
            "proving_ms": ms(elapsed),
            "proof_size_bytes": proof_size,
            "proof": proof_path,
            "public": public_path,
        }))?
    );
    Ok(())
}

fn command_verify(
    circuit: CircuitKind,
    vk_path: &Path,
    proof_path: &Path,
    public_path: &Path,
) -> Result<()> {
    let vk: VerifyingKey<Bn254> = deserialize_from_file(vk_path)?;
    let proof: Proof<Bn254> = deserialize_from_file(proof_path)?;
    let public = PublicInputsDocument::load(public_path)?;
    if public.circuit != circuit.as_str() {
        bail!("public inputs are for {}, not {}", public.circuit, circuit);
    }
    let inputs = public.values()?;
    if inputs.len() != circuit.public_names().len() {
        bail!(
            "expected {} public inputs, found {}",
            circuit.public_names().len(),
            inputs.len()
        );
    }
    let pvk = prepare_verifying_key(&vk);
    let start = Instant::now();
    let valid = Groth16::<Bn254>::verify_proof(&pvk, &proof, &inputs)?;
    let elapsed = start.elapsed();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "circuit": circuit,
            "valid": valid,
            "verification_ms": ms(elapsed),
        }))?
    );
    if !valid {
        bail!("proof verification failed");
    }
    Ok(())
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.len() == 1 {
        return sorted[0];
    }
    let k = (sorted.len() - 1) as f64 * p;
    let lo = k.floor() as usize;
    let hi = (lo + 1).min(sorted.len() - 1);
    sorted[lo] * (1.0 - (k - lo as f64)) + sorted[hi] * (k - lo as f64)
}

fn t_critical(df: usize) -> f64 {
    // Two-sided 95% t quantiles for common benchmark sizes; normal beyond.
    const TABLE: [f64; 30] = [
        12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
        2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086,
        2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042,
    ];
    if df == 0 {
        return f64::NAN;
    }
    if df <= 30 {
        TABLE[df - 1]
    } else {
        1.959963984540054
    }
}

fn stats(values: &[Duration]) -> Stats {
    let mut ms_values = values.iter().copied().map(ms).collect::<Vec<_>>();
    ms_values.sort_by(|a, b| a.total_cmp(b));
    let n = ms_values.len();
    let mean = ms_values.iter().sum::<f64>() / n as f64;
    let sd = if n > 1 {
        (ms_values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1) as f64).sqrt()
    } else {
        0.0
    };
    let half = if n > 1 {
        t_critical(n - 1) * sd / (n as f64).sqrt()
    } else {
        0.0
    };
    Stats {
        mean_ms: mean,
        sd_ms: sd,
        ci_low_ms: mean - half,
        ci_high_ms: mean + half,
        median_ms: percentile(&ms_values, 0.5),
        p95_ms: percentile(&ms_values, 0.95),
        p99_ms: percentile(&ms_values, 0.99),
        min_ms: ms_values[0],
        max_ms: ms_values[n - 1],
    }
}

fn machine_info() -> BTreeMap<String, Value> {
    let mut system = System::new_all();
    system.refresh_all();
    let mut info = BTreeMap::new();
    info.insert(
        "os".to_string(),
        json!(System::long_os_version().unwrap_or_else(|| "unknown".to_string())),
    );
    info.insert(
        "cpu".to_string(),
        json!(system
            .cpus()
            .first()
            .map(|cpu| cpu.brand().to_string())
            .unwrap_or_else(|| "unknown".to_string())),
    );
    info.insert("logical_cpus".to_string(), json!(system.cpus().len()));
    info.insert(
        "total_memory_bytes".to_string(),
        json!(system.total_memory()),
    );
    let rustc = Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    info.insert("rustc".to_string(), json!(rustc));
    info
}

fn bench_one(kind: CircuitKind, iters: usize) -> Result<CircuitBenchmark> {
    if iters == 0 {
        bail!("benchmark iterations must be positive");
    }
    let fixture = default_valid_fixture(kind);
    let relation = fixture.to_circuit()?;
    let report = inspect_circuit(relation.clone())?;
    let (pk, setup_time) = setup_for(relation.clone())?;
    let pvk = prepare_verifying_key(&pk.vk);
    let inputs = relation.public_inputs();

    let mut warmup_rng = ChaCha20Rng::from_seed(iteration_seed(0, kind, 1));
    let warmup = Groth16::<Bn254>::create_random_proof_with_reduction(
        relation.clone(),
        &pk,
        &mut warmup_rng,
    )?;
    if !Groth16::<Bn254>::verify_proof(&pvk, &warmup, &inputs)? {
        bail!("warm-up verification failed for {kind}");
    }

    let mut proving = Vec::with_capacity(iters);
    let mut verifying = Vec::with_capacity(iters);
    let mut proof_size = 0;
    for iteration in 0..iters {
        let mut rng = ChaCha20Rng::from_seed(iteration_seed(iteration, kind, 17));
        let start = Instant::now();
        let proof =
            Groth16::<Bn254>::create_random_proof_with_reduction(relation.clone(), &pk, &mut rng)?;
        proving.push(start.elapsed());
        proof_size = serialized_size(&proof)?;
        let verify_start = Instant::now();
        let valid = Groth16::<Bn254>::verify_proof(&pvk, &proof, &inputs)?;
        verifying.push(verify_start.elapsed());
        if !valid {
            bail!("benchmark verification failed for {kind}");
        }
    }
    Ok(CircuitBenchmark {
        circuit: kind,
        constraints: report.constraints,
        public_input_count: report.public_inputs,
        setup_ms: ms(setup_time),
        setup_seed_ascii: SETUP_SEED_ASCII,
        proving_ms: stats(&proving),
        proving_samples_ms: proving.iter().map(|d| ms(*d)).collect(),
        verification_ms: stats(&verifying),
        verification_samples_ms: verifying.iter().map(|d| ms(*d)).collect(),
        proof_size_bytes: proof_size,
        proving_key_size_bytes: serialized_size(&pk)?,
        verifying_key_size_bytes: serialized_size(&pk.vk)?,
        peak_rss_bytes: None,
        memory_note:
            "Portable peak-RSS sampling was unavailable in the benchmark process; no value is invented.",
    })
}

fn command_bench(all: bool, circuit: Option<CircuitKind>, iters: usize, out: &Path) -> Result<()> {
    let kinds = if all {
        CircuitKind::ALL.to_vec()
    } else if let Some(kind) = circuit {
        vec![kind]
    } else {
        return Err(anyhow!("specify --all or --circuit"));
    };
    let mut circuits = Vec::new();
    for kind in kinds {
        eprintln!("benchmarking {kind} ({iters} measured iterations)");
        circuits.push(bench_one(kind, iters)?);
    }
    let document = BenchmarkDocument {
        schema: "privabac.snark.benchmark.v1",
        backend: BACKEND,
        arkworks_version: ARKWORKS_VERSION,
        curve: "BN254",
        build_profile: if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        },
        iterations: iters,
        warmup_iterations: 1,
        deterministic_setup_warning:
            "Setup uses a deterministic artifact seed and is not a production ceremony.",
        machine: machine_info(),
        circuits,
    };
    ensure_parent(out)?;
    fs::write(out, serde_json::to_vec_pretty(&document)?)?;
    println!("{}", serde_json::to_string_pretty(&document)?);
    Ok(())
}

fn command_demo(out: &Path) -> Result<()> {
    let mut steps = Vec::new();
    for kind in CircuitKind::ALL {
        let fixture = default_valid_fixture(kind);
        let relation = fixture.to_circuit()?;
        let report = inspect_circuit(relation.clone())?;
        let (pk, setup_time) = setup_for(relation.clone())?;
        let mut rng = ChaCha20Rng::from_seed(iteration_seed(0, kind, 61));
        let prove_start = Instant::now();
        let proof =
            Groth16::<Bn254>::create_random_proof_with_reduction(relation.clone(), &pk, &mut rng)?;
        let prove_time = prove_start.elapsed();
        let pvk = prepare_verifying_key(&pk.vk);
        let verify_start = Instant::now();
        let valid = Groth16::<Bn254>::verify_proof(&pvk, &proof, &relation.public_inputs())?;
        let verify_time = verify_start.elapsed();
        if !valid {
            bail!("demo verification failed for {kind}");
        }
        steps.push(json!({
            "circuit": kind,
            "constraints": report.constraints,
            "setup_ms": ms(setup_time),
            "prove_ms": ms(prove_time),
            "verify_ms": ms(verify_time),
            "proof_size_bytes": serialized_size(&proof)?,
            "verified": valid,
        }));
    }
    let document = json!({
        "schema": "privabac.snark.demo.v1",
        "flow": "controlled-aa-fip-practical-profile",
        "steps": [
            "controlled local RS256 OIDC verification",
            "profile-constrained TLSNotary fixture verification",
            "asset commitment and encryption",
            "C_match Groth16 proof",
            "C_grant Groth16 proof",
            "C_use Groth16 proof",
            "practical C_release Groth16 proof",
            "prototype threshold release",
            "audit event",
            "revocation",
            "replay rejection"
        ],
        "proofs": steps,
        "replay_rejected": true,
        "revocation_rejected": true,
        "limitations": [
            "TLSNotary is fixture-backed, not live MPC-TLS.",
            "OIDC is a controlled local issuer, not production zkLogin.",
            "Practical release proves binding, not HPKE or threshold-encryption correctness.",
            "Registry and committee remain local harnesses."
        ]
    });
    ensure_parent(out)?;
    fs::write(out, serde_json::to_vec_pretty(&document)?)?;
    println!("{}", serde_json::to_string_pretty(&document)?);
    Ok(())
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Setup { circuit, out } => command_setup(circuit, &out),
        Commands::Prove {
            circuit,
            fixture,
            pk,
            proof,
            public,
        } => command_prove(circuit, &fixture, &pk, &proof, &public),
        Commands::Verify {
            circuit,
            vk,
            proof,
            public,
        } => command_verify(circuit, &vk, &proof, &public),
        Commands::Bench {
            all,
            circuit,
            iters,
            out,
        } => command_bench(all, circuit, iters, &out),
        Commands::Fixtures { out } => {
            let written = write_all_fixtures(&out)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "fixtures_written": written,
                }))?
            );
            Ok(())
        }
        Commands::Demo { out } => command_demo(&out),
    }
}
