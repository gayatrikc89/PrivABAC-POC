use anyhow::{anyhow, Context, Result};
use ark_bn254::Fr;
use ark_ff::PrimeField;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, str::FromStr};

pub const FIXTURE_SCHEMA: &str = "privabac.snark.fixture.v1";
pub const PUBLIC_SCHEMA: &str = "privabac.snark.public-inputs.v1";

pub fn fr_to_string(value: &Fr) -> String {
    value.into_bigint().to_string()
}

pub fn fr_from_string(value: &str) -> Result<Fr> {
    Fr::from_str(value).map_err(|_| anyhow!("invalid BN254 field element: {value}"))
}

pub fn fr_vec_from_strings(values: &[String]) -> Result<Vec<Fr>> {
    values.iter().map(|v| fr_from_string(v)).collect()
}

pub fn fr_array_from_strings<const N: usize>(values: &[String; N]) -> Result<[Fr; N]> {
    let parsed = values
        .iter()
        .map(|v| fr_from_string(v))
        .collect::<Result<Vec<_>>>()?;
    parsed
        .try_into()
        .map_err(|_| anyhow!("expected {N} field elements"))
}

pub fn fr_array_to_strings<const N: usize>(values: &[Fr; N]) -> [String; N] {
    std::array::from_fn(|i| fr_to_string(&values[i]))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SemanticSection {
    pub profile: String,
    pub relation: String,
    pub expected_valid: bool,
    pub values: BTreeMap<String, serde_json::Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicInputsDocument {
    pub schema: String,
    pub circuit: String,
    pub ordered: Vec<String>,
    pub named: BTreeMap<String, String>,
    pub metadata: BTreeMap<String, serde_json::Value>,
}

impl PublicInputsDocument {
    pub fn new(
        circuit: &str,
        names: &[&str],
        values: &[Fr],
        metadata: BTreeMap<String, serde_json::Value>,
    ) -> Self {
        let ordered = values.iter().map(fr_to_string).collect::<Vec<_>>();
        let named = names
            .iter()
            .zip(&ordered)
            .map(|(name, value)| ((*name).to_string(), value.clone()))
            .collect();
        Self {
            schema: PUBLIC_SCHEMA.to_string(),
            circuit: circuit.to_string(),
            ordered,
            named,
            metadata,
        }
    }

    pub fn values(&self) -> Result<Vec<Fr>> {
        if self.schema != PUBLIC_SCHEMA {
            return Err(anyhow!("unsupported public input schema: {}", self.schema));
        }
        fr_vec_from_strings(&self.ordered)
    }

    pub fn load(path: &std::path::Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading public inputs {}", path.display()))?;
        serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing public inputs {}", path.display()))
    }
}
