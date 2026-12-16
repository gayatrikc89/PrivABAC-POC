use crate::{
    grant_circuit::{authorization_id, authorization_id_var, authorization_secret_commitment},
    hash::{digest_binding, domain, h_snark, h_snark_var, sha256_limbs},
    merkle::{compute_root_var, field_commitment, MERKLE_DEPTH},
    types::{
        fr_array_from_strings, fr_array_to_strings, fr_from_string, fr_to_string, SemanticSection,
    },
    use_circuit::use_nullifier,
};
use anyhow::Result;
use ark_bn254::Fr;
use ark_r1cs_std::{alloc::AllocVar, eq::EqGadget, fields::fp::FpVar, uint64::UInt64};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use serde::{Deserialize, Serialize};

pub const RELEASE_PUBLIC_NAMES: [&str; 14] = [
    "authorization_id",
    "buyer_public_key_commitment",
    "asset_root",
    "selected_field_commitment",
    "dek_commitment",
    "release_package_digest",
    "tlsnotary_statement_binding",
    "registry_state_digest",
    "use_nullifier",
    "disclosure_mode",
    "field_id",
    "package_sha256_hi",
    "package_sha256_lo",
    "use_index",
];

#[derive(Clone, Debug)]
pub struct ReleaseCircuit {
    pub authorization_id: Fr,
    pub buyer_public_key_commitment: Fr,
    pub asset_root: Fr,
    pub selected_field_commitment: Fr,
    pub dek_commitment: Fr,
    pub release_package_digest: Fr,
    pub tlsnotary_statement_binding: Fr,
    pub registry_state_digest: Fr,
    pub use_nullifier: Fr,
    pub disclosure_mode: u64,
    pub field_id: Fr,
    pub package_sha256_hi: Fr,
    pub package_sha256_lo: Fr,
    pub use_index: u64,
    pub field_value: u64,
    pub field_blinding: Fr,
    pub field_path: [Fr; MERKLE_DEPTH],
    pub field_index: u8,
    pub dek: Fr,
    pub dek_blinding: Fr,
    pub authorization_secret: Fr,
    pub request_id: Fr,
    pub purpose_label_commitment: Fr,
    pub expiry: u64,
    pub use_cap: u64,
}

pub fn dek_commitment(dek: Fr, blinding: Fr) -> Fr {
    h_snark(domain::DEK_COMMITMENT, &[dek, blinding])
}

#[allow(clippy::too_many_arguments)]
pub fn release_package_digest(
    authorization_id: Fr,
    buyer: Fr,
    selected_field_commitment: Fr,
    dek_commitment: Fr,
    tls_binding: Fr,
    registry_state: Fr,
    use_nullifier: Fr,
    mode: u64,
    package_hi: Fr,
    package_lo: Fr,
) -> Fr {
    let external_package_binding = h_snark(domain::EXTERNAL_DIGEST, &[package_hi, package_lo]);
    h_snark(
        domain::RELEASE_PACKAGE,
        &[
            authorization_id,
            buyer,
            selected_field_commitment,
            dek_commitment,
            tls_binding,
            registry_state,
            use_nullifier,
            Fr::from(mode),
            external_package_binding,
        ],
    )
}

impl ReleaseCircuit {
    pub fn public_inputs(&self) -> Vec<Fr> {
        vec![
            self.authorization_id,
            self.buyer_public_key_commitment,
            self.asset_root,
            self.selected_field_commitment,
            self.dek_commitment,
            self.release_package_digest,
            self.tlsnotary_statement_binding,
            self.registry_state_digest,
            self.use_nullifier,
            Fr::from(self.disclosure_mode),
            self.field_id,
            self.package_sha256_hi,
            self.package_sha256_lo,
            Fr::from(self.use_index),
        ]
    }
}

impl ConstraintSynthesizer<Fr> for ReleaseCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let auth_id = FpVar::new_input(cs.clone(), || Ok(self.authorization_id))?;
        let buyer = FpVar::new_input(cs.clone(), || Ok(self.buyer_public_key_commitment))?;
        let asset_root = FpVar::new_input(cs.clone(), || Ok(self.asset_root))?;
        let selected_field = FpVar::new_input(cs.clone(), || Ok(self.selected_field_commitment))?;
        let public_dek_commitment = FpVar::new_input(cs.clone(), || Ok(self.dek_commitment))?;
        let public_release_digest =
            FpVar::new_input(cs.clone(), || Ok(self.release_package_digest))?;
        let tls_binding = FpVar::new_input(cs.clone(), || Ok(self.tlsnotary_statement_binding))?;
        let registry_state = FpVar::new_input(cs.clone(), || Ok(self.registry_state_digest))?;
        let public_use_nullifier = FpVar::new_input(cs.clone(), || Ok(self.use_nullifier))?;
        let mode = FpVar::new_input(cs.clone(), || Ok(Fr::from(self.disclosure_mode)))?;
        let field_id = FpVar::new_input(cs.clone(), || Ok(self.field_id))?;
        let package_hi = FpVar::new_input(cs.clone(), || Ok(self.package_sha256_hi))?;
        let package_lo = FpVar::new_input(cs.clone(), || Ok(self.package_sha256_lo))?;
        let use_index_public = FpVar::new_input(cs.clone(), || Ok(Fr::from(self.use_index)))?;

        let value = UInt64::new_witness(cs.clone(), || Ok(self.field_value))?;
        let blinding = FpVar::new_witness(cs.clone(), || Ok(self.field_blinding))?;
        let computed_field_commitment = h_snark_var(
            domain::FIELD_COMMITMENT,
            &[field_id.clone(), value.to_fp()?, blinding],
        )?;
        computed_field_commitment.enforce_equal(&selected_field)?;
        let leaf = h_snark_var(
            domain::FIELD_LEAF,
            &[field_id.clone(), computed_field_commitment.clone()],
        )?;
        compute_root_var(cs.clone(), leaf, &self.field_path, self.field_index)?
            .enforce_equal(&asset_root)?;

        let dek = FpVar::new_witness(cs.clone(), || Ok(self.dek))?;
        let dek_blinding = FpVar::new_witness(cs.clone(), || Ok(self.dek_blinding))?;
        h_snark_var(domain::DEK_COMMITMENT, &[dek, dek_blinding])?
            .enforce_equal(&public_dek_commitment)?;

        let secret = FpVar::new_witness(cs.clone(), || Ok(self.authorization_secret))?;
        let secret_commitment = h_snark_var(domain::AUTH_SECRET, &[secret.clone()])?;
        let request = FpVar::new_witness(cs.clone(), || Ok(self.request_id))?;
        let purpose = FpVar::new_witness(cs.clone(), || Ok(self.purpose_label_commitment))?;
        let expiry = UInt64::new_witness(cs.clone(), || Ok(self.expiry))?;
        let cap = UInt64::new_witness(cs.clone(), || Ok(self.use_cap))?;
        let selected_root = h_snark_var(
            domain::SELECTED_ROOT,
            &[
                FpVar::Constant(Fr::from(1u64)),
                field_id,
                computed_field_commitment,
                FpVar::Constant(Fr::from(0u64)),
                FpVar::Constant(Fr::from(0u64)),
                FpVar::Constant(Fr::from(0u64)),
                FpVar::Constant(Fr::from(0u64)),
                FpVar::Constant(Fr::from(0u64)),
                FpVar::Constant(Fr::from(0u64)),
            ],
        )?;
        authorization_id_var(
            buyer.clone(),
            request,
            asset_root,
            purpose,
            expiry.to_fp()?,
            cap.to_fp()?,
            mode.clone(),
            secret_commitment,
            selected_root,
        )?
        .enforce_equal(&auth_id)?;
        h_snark_var(
            domain::USE_NULLIFIER,
            &[secret, auth_id.clone(), use_index_public],
        )?
        .enforce_equal(&public_use_nullifier)?;

        let external_package_binding =
            h_snark_var(domain::EXTERNAL_DIGEST, &[package_hi, package_lo])?;
        h_snark_var(
            domain::RELEASE_PACKAGE,
            &[
                auth_id,
                buyer,
                selected_field,
                public_dek_commitment,
                tls_binding,
                registry_state,
                public_use_nullifier,
                mode,
                external_package_binding,
            ],
        )?
        .enforce_equal(&public_release_digest)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleasePublicJson {
    pub authorization_id: String,
    pub buyer_public_key_commitment: String,
    pub asset_root: String,
    pub selected_field_commitment: String,
    pub dek_commitment: String,
    pub release_package_digest: String,
    pub tlsnotary_statement_binding: String,
    pub registry_state_digest: String,
    pub use_nullifier: String,
    pub disclosure_mode: u64,
    pub field_id: String,
    pub package_sha256_hi: String,
    pub package_sha256_lo: String,
    pub use_index: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleaseWitnessJson {
    pub field_value: u64,
    pub field_blinding: String,
    pub field_path: [String; MERKLE_DEPTH],
    pub field_index: u8,
    pub dek: String,
    pub dek_blinding: String,
    pub authorization_secret: String,
    pub request_id: String,
    pub purpose_label_commitment: String,
    pub expiry: u64,
    pub use_cap: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleaseFixture {
    pub schema: String,
    pub case: String,
    pub public: ReleasePublicJson,
    pub witness: ReleaseWitnessJson,
    pub semantic: SemanticSection,
}

impl ReleaseFixture {
    pub fn to_circuit(&self) -> Result<ReleaseCircuit> {
        Ok(ReleaseCircuit {
            authorization_id: fr_from_string(&self.public.authorization_id)?,
            buyer_public_key_commitment: fr_from_string(&self.public.buyer_public_key_commitment)?,
            asset_root: fr_from_string(&self.public.asset_root)?,
            selected_field_commitment: fr_from_string(&self.public.selected_field_commitment)?,
            dek_commitment: fr_from_string(&self.public.dek_commitment)?,
            release_package_digest: fr_from_string(&self.public.release_package_digest)?,
            tlsnotary_statement_binding: fr_from_string(&self.public.tlsnotary_statement_binding)?,
            registry_state_digest: fr_from_string(&self.public.registry_state_digest)?,
            use_nullifier: fr_from_string(&self.public.use_nullifier)?,
            disclosure_mode: self.public.disclosure_mode,
            field_id: fr_from_string(&self.public.field_id)?,
            package_sha256_hi: fr_from_string(&self.public.package_sha256_hi)?,
            package_sha256_lo: fr_from_string(&self.public.package_sha256_lo)?,
            use_index: self.public.use_index,
            field_value: self.witness.field_value,
            field_blinding: fr_from_string(&self.witness.field_blinding)?,
            field_path: fr_array_from_strings(&self.witness.field_path)?,
            field_index: self.witness.field_index,
            dek: fr_from_string(&self.witness.dek)?,
            dek_blinding: fr_from_string(&self.witness.dek_blinding)?,
            authorization_secret: fr_from_string(&self.witness.authorization_secret)?,
            request_id: fr_from_string(&self.witness.request_id)?,
            purpose_label_commitment: fr_from_string(&self.witness.purpose_label_commitment)?,
            expiry: self.witness.expiry,
            use_cap: self.witness.use_cap,
        })
    }

    pub fn from_circuit(case: &str, circuit: &ReleaseCircuit, semantic: SemanticSection) -> Self {
        Self {
            schema: crate::types::FIXTURE_SCHEMA.to_string(),
            case: case.to_string(),
            public: ReleasePublicJson {
                authorization_id: fr_to_string(&circuit.authorization_id),
                buyer_public_key_commitment: fr_to_string(&circuit.buyer_public_key_commitment),
                asset_root: fr_to_string(&circuit.asset_root),
                selected_field_commitment: fr_to_string(&circuit.selected_field_commitment),
                dek_commitment: fr_to_string(&circuit.dek_commitment),
                release_package_digest: fr_to_string(&circuit.release_package_digest),
                tlsnotary_statement_binding: fr_to_string(&circuit.tlsnotary_statement_binding),
                registry_state_digest: fr_to_string(&circuit.registry_state_digest),
                use_nullifier: fr_to_string(&circuit.use_nullifier),
                disclosure_mode: circuit.disclosure_mode,
                field_id: fr_to_string(&circuit.field_id),
                package_sha256_hi: fr_to_string(&circuit.package_sha256_hi),
                package_sha256_lo: fr_to_string(&circuit.package_sha256_lo),
                use_index: circuit.use_index,
            },
            witness: ReleaseWitnessJson {
                field_value: circuit.field_value,
                field_blinding: fr_to_string(&circuit.field_blinding),
                field_path: fr_array_to_strings(&circuit.field_path),
                field_index: circuit.field_index,
                dek: fr_to_string(&circuit.dek),
                dek_blinding: fr_to_string(&circuit.dek_blinding),
                authorization_secret: fr_to_string(&circuit.authorization_secret),
                request_id: fr_to_string(&circuit.request_id),
                purpose_label_commitment: fr_to_string(&circuit.purpose_label_commitment),
                expiry: circuit.expiry,
                use_cap: circuit.use_cap,
            },
            semantic,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_release_circuit(
    buyer: Fr,
    request: Fr,
    purpose: Fr,
    expiry: u64,
    cap: u64,
    mode: u64,
    secret: Fr,
    asset_root: Fr,
    field_id: Fr,
    field_value: u64,
    field_blinding: Fr,
    field_path: [Fr; MERKLE_DEPTH],
    field_index: u8,
    dek: Fr,
    dek_blinding: Fr,
    registry_state: Fr,
    use_index: u64,
) -> ReleaseCircuit {
    let selected_field_commitment =
        field_commitment(field_id, Fr::from(field_value), field_blinding);
    let selected_ids = [field_id, Fr::from(0u64), Fr::from(0u64), Fr::from(0u64)];
    let selected_commitments = [
        selected_field_commitment,
        Fr::from(0u64),
        Fr::from(0u64),
        Fr::from(0u64),
    ];
    let selected_root =
        crate::grant_circuit::selected_root(1, &selected_ids, &selected_commitments);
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
    let use_nf = use_nullifier(secret, auth_id, use_index);
    let dek_commitment = dek_commitment(dek, dek_blinding);
    let tls_binding = digest_binding(b"controlled-aa-tlsnotary-statement-v1");
    let (package_hi, package_lo) = sha256_limbs(b"controlled-aa-release-package-bytes-v1");
    let release_digest = release_package_digest(
        auth_id,
        buyer,
        selected_field_commitment,
        dek_commitment,
        tls_binding,
        registry_state,
        use_nf,
        mode,
        package_hi,
        package_lo,
    );
    ReleaseCircuit {
        authorization_id: auth_id,
        buyer_public_key_commitment: buyer,
        asset_root,
        selected_field_commitment,
        dek_commitment,
        release_package_digest: release_digest,
        tlsnotary_statement_binding: tls_binding,
        registry_state_digest: registry_state,
        use_nullifier: use_nf,
        disclosure_mode: mode,
        field_id,
        package_sha256_hi: package_hi,
        package_sha256_lo: package_lo,
        use_index,
        field_value,
        field_blinding,
        field_path,
        field_index,
        dek,
        dek_blinding,
        authorization_secret: secret,
        request_id: request,
        purpose_label_commitment: purpose,
        expiry,
        use_cap: cap,
    }
}
