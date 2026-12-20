//! Blastbox v1 dispatcher receipts. Only the operator supplies the trust anchor.
use crate::{check, Error, Result};
use base64::{engine::general_purpose::URL_SAFE, Engine};
use openssl::{
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Public},
    sign::Verifier,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{env, fmt::Write, fs::File, io::Read};

pub struct Pin {
    key: PKey<Public>,
    id: String,
}

// Match attest_wire.canonical: sorted keys, no floats, Python ensure_ascii.
pub fn canonical(doc: &Value) -> Result<Vec<u8>> {
    fn validate(v: &Value) -> bool {
        match v {
            Value::Number(n) => !n.is_f64(),
            Value::Array(a) => a.iter().all(validate),
            Value::Object(m) => m.values().all(validate),
            _ => true,
        }
    }
    check(validate(doc))?;
    let mut sorted = doc.clone();
    sorted.sort_all_objects();
    let mut result = String::new();
    for c in sorted.to_string().chars() {
        if c <= '~' {
            result.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                write!(result, "\\u{unit:04x}").unwrap();
            }
        }
    }
    Ok(result.into_bytes())
}

impl Pin {
    pub fn load() -> Result<Self> {
        let path = env::var_os("CLAMAV_ARGON_PIN").ok_or(Error::Invalid)?;
        let file = File::open(path).map_err(|_| Error::Invalid)?;
        check(file.metadata().map_err(|_| Error::Invalid)?.is_file())?;
        let mut pem = Vec::new();
        file.take(8193)
            .read_to_end(&mut pem)
            .map_err(|_| Error::Invalid)?;
        check(pem.len() <= 8192)?;
        Self::parse(&pem)
    }

    pub fn parse(pem: &[u8]) -> Result<Self> {
        let key = PKey::public_key_from_pem(pem).map_err(|_| Error::Invalid)?;
        let ec = key.ec_key().map_err(|_| Error::Invalid)?;
        check(ec.group().curve_name() == Some(Nid::X9_62_PRIME256V1))?;
        ec.check_key().map_err(|_| Error::Invalid)?;
        let der = key.public_key_to_der().map_err(|_| Error::Invalid)?;
        let id = format!("{:x}", Sha256::digest(der))[..16].to_owned();
        Ok(Self { key, id })
    }

    pub fn verify(
        &self,
        envelope: &Value,
        job: &str,
        engine: &str,
        input: &str,
        metadata: &str,
    ) -> Result<()> {
        let doc = &envelope["attestation"];
        check(
            doc["v"] == 1
                && doc["alg"] == "ES256"
                && doc["status"] == "done"
                && doc["key_id"] == self.id
                && doc["job_id"] == job
                && doc["engine"] == engine
                && doc["input_sha256"] == input
                && doc["metadata_sha256"] == metadata
                && doc["net_policy_effective"] == "none",
        )?;
        let encoded = envelope["signature"].as_str().ok_or(Error::Invalid)?;
        check(encoded.len() <= 100)?;
        let sig = URL_SAFE.decode(encoded).map_err(|_| Error::Invalid)?;
        let mut verifier =
            Verifier::new(MessageDigest::sha256(), &self.key).map_err(|_| Error::Invalid)?;
        verifier
            .update(&canonical(doc)?)
            .map_err(|_| Error::Invalid)?;
        check(verifier.verify(&sig).map_err(|_| Error::Invalid)?)
    }
}
