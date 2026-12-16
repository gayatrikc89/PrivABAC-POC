use crate::{
    grant_circuit::{
        authorization_id, authorization_secret_commitment, grant_nullifier, selected_root,
        wallet_authority_commitment, GrantCircuit, GrantFixture, MAX_SELECTED_FIELDS,
    },
    match_circuit::{
        make_field, make_match_nullifier, predicate_commitment, MatchCircuit, MatchFixture,
    },
    merkle::{merkle_path, merkle_root, MERKLE_DEPTH},
    release_circuit::{build_release_circuit, ReleaseFixture},
    types::{SemanticSection, FIXTURE_SCHEMA},
    use_circuit::{build_use_circuit, registry_state_digest, use_nullifier, UseFixture},
    AnyCircuit, CircuitKind,
};
use anyhow::{anyhow, Context, Result};
use ark_bn254::Fr;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug)]
pub enum AnyFixture {
    Match(MatchFixture),
    Grant(GrantFixture),
    Use(UseFixture),
    Release(ReleaseFixture),
}

impl AnyFixture {
    pub fn circuit_kind(&self) -> CircuitKind {
        match self {
            Self::Match(_) => CircuitKind::Match,
            Self::Grant(_) => CircuitKind::Grant,
            Self::Use(_) => CircuitKind::Use,
            Self::Release(_) => CircuitKind::Release,
        }
    }

    pub fn case(&self) -> &str {
        match self {
            Self::Match(v) => &v.case,
            Self::Grant(v) => &v.case,
            Self::Use(v) => &v.case,
            Self::Release(v) => &v.case,
        }
    }

    pub fn expected_valid(&self) -> bool {
        match self {
            Self::Match(v) => v.semantic.expected_valid,
            Self::Grant(v) => v.semantic.expected_valid,
            Self::Use(v) => v.semantic.expected_valid,
            Self::Release(v) => v.semantic.expected_valid,
        }
    }

    pub fn to_circuit(&self) -> Result<AnyCircuit> {
        Ok(match self {
            Self::Match(v) => AnyCircuit::Match(v.to_circuit()?),
            Self::Grant(v) => AnyCircuit::Grant(v.to_circuit()?),
            Self::Use(v) => AnyCircuit::Use(v.to_circuit()?),
            Self::Release(v) => AnyCircuit::Release(v.to_circuit()?),
        })
    }

    pub fn to_value(&self) -> Result<Value> {
        let mut value = match self {
            Self::Match(v) => serde_json::to_value(v)?,
            Self::Grant(v) => serde_json::to_value(v)?,
            Self::Use(v) => serde_json::to_value(v)?,
            Self::Release(v) => serde_json::to_value(v)?,
        };
        value
            .as_object_mut()
            .ok_or_else(|| anyhow!("fixture did not serialize as an object"))?
            .insert(
                "circuit".to_string(),
                Value::String(self.circuit_kind().as_str().to_string()),
            );
        Ok(value)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating fixture directory {}", parent.display()))?;
        }
        fs::write(path, serde_json::to_vec_pretty(&self.to_value()?)?)
            .with_context(|| format!("writing fixture {}", path.display()))
    }

    pub fn load(path: &Path) -> Result<Self> {
        let bytes =
            fs::read(path).with_context(|| format!("reading fixture {}", path.display()))?;
        let value: Value = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing fixture {}", path.display()))?;
        let circuit = value
            .get("circuit")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("fixture lacks circuit identifier"))?;
        Ok(match CircuitKind::parse(circuit)? {
            CircuitKind::Match => Self::Match(serde_json::from_value(value)?),
            CircuitKind::Grant => Self::Grant(serde_json::from_value(value)?),
            CircuitKind::Use => Self::Use(serde_json::from_value(value)?),
            CircuitKind::Release => Self::Release(serde_json::from_value(value)?),
        })
    }
}

fn semantic(relation: &str, valid: bool, failure: &str) -> SemanticSection {
    let mut values = BTreeMap::new();
    values.insert("failure_case".to_string(), json!(failure));
    values.insert("field_id".to_string(), json!(101));
    values.insert("field_value".to_string(), json!(185000));
    values.insert("predicate_min".to_string(), json!(100000));
    values.insert("predicate_max".to_string(), json!(250000));
    values.insert("use_cap".to_string(), json!(2));
    values.insert("use_index".to_string(), json!(0));
    values.insert("checked_epoch".to_string(), json!(1765334400u64));
    values.insert("expiry".to_string(), json!(2000000000u64));
    SemanticSection {
        profile: "controlled-aa-fip-v1".to_string(),
        relation: relation.to_string(),
        expected_valid: valid,
        values,
    }
}

#[derive(Clone)]
struct CommonData {
    field_id: Fr,
    field_value: u64,
    field_blinding: Fr,
    field_commitment: Fr,
    asset_root: Fr,
    field_path: [Fr; MERKLE_DEPTH],
    field_index: u8,
    buyer: Fr,
    request: Fr,
    purpose: Fr,
    expiry: u64,
    cap: u64,
    mode: u64,
    auth_secret: Fr,
    wallet_secret: Fr,
    selected_root: Fr,
    auth_id: Fr,
    secret_commitment: Fr,
    status_version: u64,
    registry_state: Fr,
}

fn common_data() -> CommonData {
    let field_id = Fr::from(101u64);
    let field_value = 185_000u64;
    let field_blinding = Fr::from(44_001u64);
    let (field_commitment, field_leaf) = make_field(field_id, field_value, field_blinding);
    let mut leaves = vec![Fr::from(0u64); 4];
    let field_index = 3u8;
    leaves[field_index as usize] = field_leaf;
    let asset_root = merkle_root(&leaves);
    let field_path = merkle_path(&leaves, field_index as usize);
    let buyer = Fr::from(55_001u64);
    let request = Fr::from(66_001u64);
    let purpose = Fr::from(77_001u64);
    let expiry = 2_000_000_000u64;
    let cap = 2u64;
    let mode = 1u64;
    let auth_secret = Fr::from(88_001u64);
    let wallet_secret = Fr::from(99_001u64);
    let ids = [field_id, Fr::from(0u64), Fr::from(0u64), Fr::from(0u64)];
    let commitments = [
        field_commitment,
        Fr::from(0u64),
        Fr::from(0u64),
        Fr::from(0u64),
    ];
    let selected_root = selected_root(1, &ids, &commitments);
    let secret_commitment = authorization_secret_commitment(auth_secret);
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
    let status_version = 7;
    let registry_state = registry_state_digest(auth_id, status_version);
    CommonData {
        field_id,
        field_value,
        field_blinding,
        field_commitment,
        asset_root,
        field_path,
        field_index,
        buyer,
        request,
        purpose,
        expiry,
        cap,
        mode,
        auth_secret,
        wallet_secret,
        selected_root,
        auth_id,
        secret_commitment,
        status_version,
        registry_state,
    }
}

fn valid_match(common: &CommonData) -> MatchCircuit {
    let params = [100_000, 250_000, 0, 0, 0, 0, 0, 0];
    let match_secret = Fr::from(111_001u64);
    let template = Fr::from(2u64);
    let params_commitment = predicate_commitment(&params, 0);
    let profile = Fr::from(121_001u64);
    let epoch = Fr::from(1_765_334_400u64);
    MatchCircuit {
        request_id: common.request,
        asset_root: common.asset_root,
        predicate_template_id: template,
        predicate_parameters_commitment: params_commitment,
        platform_profile_id: profile,
        epoch,
        match_nullifier: make_match_nullifier(
            match_secret,
            common.request,
            common.asset_root,
            template,
            params_commitment,
            profile,
            epoch,
        ),
        field_id: common.field_id,
        field_value: common.field_value,
        field_blinding: common.field_blinding,
        merkle_path: common.field_path,
        merkle_index: common.field_index,
        match_secret,
        predicate_values: params,
        set_len: 0,
    }
}

fn valid_grant(common: &CommonData) -> GrantCircuit {
    let mut ids = [Fr::from(0u64); MAX_SELECTED_FIELDS];
    let mut commitments = [Fr::from(0u64); MAX_SELECTED_FIELDS];
    let mut paths = [[Fr::from(0u64); MERKLE_DEPTH]; MAX_SELECTED_FIELDS];
    let mut indices = [0u8; MAX_SELECTED_FIELDS];
    ids[0] = common.field_id;
    commitments[0] = common.field_commitment;
    paths[0] = common.field_path;
    indices[0] = common.field_index;
    GrantCircuit {
        authorization_id: common.auth_id,
        buyer_public_key_commitment: common.buyer,
        request_id: common.request,
        asset_root: common.asset_root,
        purpose_label_commitment: common.purpose,
        expiry: common.expiry,
        use_cap: common.cap,
        disclosure_mode: common.mode,
        authorization_secret_commitment: common.secret_commitment,
        wallet_authority_commitment: wallet_authority_commitment(common.wallet_secret),
        grant_nullifier: grant_nullifier(common.wallet_secret, common.auth_id),
        authorization_secret: common.auth_secret,
        wallet_secret: common.wallet_secret,
        selected_field_ids: ids,
        selected_field_commitments: commitments,
        selected_paths: paths,
        selected_indices: indices,
        selected_count: 1,
    }
}

pub fn default_valid_fixture(kind: CircuitKind) -> AnyFixture {
    let common = common_data();
    match kind {
        CircuitKind::Match => AnyFixture::Match(MatchFixture::from_circuit(
            "valid",
            &valid_match(&common),
            semantic("C_match", true, "none"),
        )),
        CircuitKind::Grant => AnyFixture::Grant(GrantFixture::from_circuit(
            "valid",
            &valid_grant(&common),
            semantic("C_grant", true, "none"),
        )),
        CircuitKind::Use => {
            let circuit = build_use_circuit(
                common.buyer,
                common.purpose,
                common.expiry,
                common.cap,
                common.mode,
                common.auth_secret,
                common.request,
                common.asset_root,
                common.selected_root,
                common.status_version,
                1_765_334_400,
                0,
            );
            AnyFixture::Use(UseFixture::from_circuit(
                "valid",
                &circuit,
                semantic("C_use", true, "none"),
            ))
        }
        CircuitKind::Release => {
            let circuit = build_release_circuit(
                common.buyer,
                common.request,
                common.purpose,
                common.expiry,
                common.cap,
                common.mode,
                common.auth_secret,
                common.asset_root,
                common.field_id,
                common.field_value,
                common.field_blinding,
                common.field_path,
                common.field_index,
                Fr::from(131_001u64),
                Fr::from(141_001u64),
                common.registry_state,
                0,
            );
            AnyFixture::Release(ReleaseFixture::from_circuit(
                "valid",
                &circuit,
                semantic("C_release_practical", true, "none"),
            ))
        }
    }
}

pub fn all_fixtures() -> Vec<(PathBuf, AnyFixture)> {
    let common = common_data();
    let valid_match_circuit = valid_match(&common);
    let valid_match = MatchFixture::from_circuit(
        "valid",
        &valid_match_circuit,
        semantic("C_match", true, "none"),
    );
    let mut wrong_predicate_circuit = valid_match_circuit.clone();
    wrong_predicate_circuit.predicate_values = [200_001, 250_000, 0, 0, 0, 0, 0, 0];
    wrong_predicate_circuit.predicate_parameters_commitment =
        predicate_commitment(&wrong_predicate_circuit.predicate_values, 0);
    wrong_predicate_circuit.match_nullifier = make_match_nullifier(
        wrong_predicate_circuit.match_secret,
        wrong_predicate_circuit.request_id,
        wrong_predicate_circuit.asset_root,
        wrong_predicate_circuit.predicate_template_id,
        wrong_predicate_circuit.predicate_parameters_commitment,
        wrong_predicate_circuit.platform_profile_id,
        wrong_predicate_circuit.epoch,
    );
    let wrong_predicate = MatchFixture::from_circuit(
        "wrong_predicate",
        &wrong_predicate_circuit,
        semantic("C_match", false, "wrong_predicate"),
    );
    let mut wrong_path_circuit = valid_match_circuit.clone();
    wrong_path_circuit.merkle_path[0] += Fr::from(1u64);
    let wrong_path = MatchFixture::from_circuit(
        "wrong_merkle_path",
        &wrong_path_circuit,
        semantic("C_match", false, "wrong_merkle_path"),
    );

    let valid_grant_circuit = valid_grant(&common);
    let valid_grant = GrantFixture::from_circuit(
        "valid",
        &valid_grant_circuit,
        semantic("C_grant", true, "none"),
    );
    let mut wrong_buyer_circuit = valid_grant_circuit.clone();
    wrong_buyer_circuit.buyer_public_key_commitment += Fr::from(1u64);
    let wrong_buyer = GrantFixture::from_circuit(
        "wrong_buyer_binding",
        &wrong_buyer_circuit,
        semantic("C_grant", false, "wrong_buyer_binding"),
    );

    let valid_use_circuit = build_use_circuit(
        common.buyer,
        common.purpose,
        common.expiry,
        common.cap,
        common.mode,
        common.auth_secret,
        common.request,
        common.asset_root,
        common.selected_root,
        common.status_version,
        1_765_334_400,
        0,
    );
    let valid_use =
        UseFixture::from_circuit("valid", &valid_use_circuit, semantic("C_use", true, "none"));
    let mut replay_mismatch_circuit = valid_use_circuit.clone();
    replay_mismatch_circuit.use_nullifier += Fr::from(1u64);
    let replay_mismatch = UseFixture::from_circuit(
        "replay_nullifier_mismatch",
        &replay_mismatch_circuit,
        semantic("C_use", false, "replay_nullifier_mismatch"),
    );
    let mut over_cap_circuit = valid_use_circuit.clone();
    over_cap_circuit.use_index = common.cap;
    over_cap_circuit.use_nullifier = use_nullifier(common.auth_secret, common.auth_id, common.cap);
    let over_cap = UseFixture::from_circuit(
        "over_cap",
        &over_cap_circuit,
        semantic("C_use", false, "over_cap"),
    );

    let valid_release_circuit = build_release_circuit(
        common.buyer,
        common.request,
        common.purpose,
        common.expiry,
        common.cap,
        common.mode,
        common.auth_secret,
        common.asset_root,
        common.field_id,
        common.field_value,
        common.field_blinding,
        common.field_path,
        common.field_index,
        Fr::from(131_001u64),
        Fr::from(141_001u64),
        common.registry_state,
        0,
    );
    let valid_release = ReleaseFixture::from_circuit(
        "valid",
        &valid_release_circuit,
        semantic("C_release_practical", true, "none"),
    );
    let mut wrong_dek_circuit = valid_release_circuit.clone();
    wrong_dek_circuit.dek += Fr::from(1u64);
    let wrong_dek = ReleaseFixture::from_circuit(
        "wrong_dek_opening",
        &wrong_dek_circuit,
        semantic("C_release_practical", false, "wrong_dek_opening"),
    );
    let mut wrong_release_digest_circuit = valid_release_circuit.clone();
    wrong_release_digest_circuit.release_package_digest += Fr::from(1u64);
    let wrong_release_digest = ReleaseFixture::from_circuit(
        "wrong_release_digest",
        &wrong_release_digest_circuit,
        semantic("C_release_practical", false, "wrong_release_digest"),
    );

    vec![
        (
            PathBuf::from("match_valid.json"),
            AnyFixture::Match(valid_match),
        ),
        (
            PathBuf::from("match_invalid_wrong_predicate.json"),
            AnyFixture::Match(wrong_predicate),
        ),
        (
            PathBuf::from("match_invalid_wrong_merkle_path.json"),
            AnyFixture::Match(wrong_path),
        ),
        (
            PathBuf::from("grant_valid.json"),
            AnyFixture::Grant(valid_grant),
        ),
        (
            PathBuf::from("grant_invalid_wrong_buyer_binding.json"),
            AnyFixture::Grant(wrong_buyer),
        ),
        (PathBuf::from("use_valid.json"), AnyFixture::Use(valid_use)),
        (
            PathBuf::from("use_invalid_replay_nullifier_mismatch.json"),
            AnyFixture::Use(replay_mismatch),
        ),
        (
            PathBuf::from("use_invalid_over_cap.json"),
            AnyFixture::Use(over_cap),
        ),
        (
            PathBuf::from("release_valid.json"),
            AnyFixture::Release(valid_release),
        ),
        (
            PathBuf::from("release_invalid_wrong_dek_opening.json"),
            AnyFixture::Release(wrong_dek),
        ),
        (
            PathBuf::from("release_invalid_wrong_release_digest.json"),
            AnyFixture::Release(wrong_release_digest),
        ),
    ]
}

pub fn write_all_fixtures(out_dir: &Path) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(out_dir)
        .with_context(|| format!("creating fixture output {}", out_dir.display()))?;
    let mut written = Vec::new();
    for (name, fixture) in all_fixtures() {
        let path = out_dir.join(name);
        fixture.save(&path)?;
        written.push(path);
    }
    Ok(written)
}

pub fn validate_fixture_schema(fixture: &AnyFixture) -> Result<()> {
    let schema = match fixture {
        AnyFixture::Match(v) => &v.schema,
        AnyFixture::Grant(v) => &v.schema,
        AnyFixture::Use(v) => &v.schema,
        AnyFixture::Release(v) => &v.schema,
    };
    if schema != FIXTURE_SCHEMA {
        return Err(anyhow!("unsupported fixture schema: {schema}"));
    }
    Ok(())
}
