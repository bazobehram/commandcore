//! Reference verifier. No live dispatch or replay-store wiring.
use crate::policy::{is_allowed, PermissionProfile};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, VerifyingKey};
use regex::Regex;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

pub const DOMAIN: &[u8] = b"commandcore-owner-job-v1\0";
const MAX_PAYLOAD: usize = 64 * 1024;
const SAFE_INTEGER: i64 = (1_i64 << 53) - 1;
const FIELDS: [&str; 10] = [
    "version",
    "device_id",
    "audience",
    "execution_id",
    "nonce",
    "issued_at",
    "expires_at",
    "profile",
    "tool",
    "arguments",
];

// serde_json::Value alone silently replaces duplicate object keys. The signed
// payload must be checked at every depth before any fields are interpreted.
struct StrictJson(usize);

impl<'de> DeserializeSeed<'de> for StrictJson {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        if self.0 > 24 {
            return Err(de::Error::custom("job nesting limit"));
        }
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictJson {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded JSON with unique keys and safe integers")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        if !(-SAFE_INTEGER..=SAFE_INTEGER).contains(&v) {
            return Err(E::custom("unsafe integer"));
        }
        Ok(Value::from(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        if v > SAFE_INTEGER as u64 {
            return Err(E::custom("unsafe integer"));
        }
        Ok(Value::from(v))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Value, E> {
        Err(E::custom("unsupported numeric representation"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut result = Vec::new();
        while let Some(value) = seq.next_element_seed(StrictJson(self.0 + 1))? {
            result.push(value);
        }
        Ok(Value::Array(result))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut result = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if self.0 >= 24 || result.contains_key(&key) {
                return Err(de::Error::custom("duplicate field or nesting limit"));
            }
            let value = map.next_value_seed(StrictJson(self.0 + 1))?;
            result.insert(key, value);
        }
        Ok(Value::Object(result))
    }
}

pub(crate) fn parse_strict(data: &[u8]) -> Result<Value> {
    let mut d = serde_json::Deserializer::from_slice(data);
    let value = StrictJson(0).deserialize(&mut d)?;
    d.end()?;
    Ok(value)
}

fn decode(value: &Value, maximum: usize) -> Result<Vec<u8>> {
    let value = value.as_str().context("invalid job envelope")?;
    ensure!(
        value.len() <= maximum.div_ceil(3) * 4,
        "invalid job envelope"
    );
    let decoded = B64.decode(value)?;
    ensure!(
        decoded.len() <= maximum && B64.encode(&decoded) == value,
        "invalid job envelope"
    );
    Ok(decoded)
}

fn text<'a>(job: &'a Value, field: &str) -> Result<&'a str> {
    job[field].as_str().context("invalid job field")
}

fn profile(value: &str) -> Result<PermissionProfile> {
    match value {
        "READ_ONLY" => Ok(PermissionProfile::ReadOnly),
        "STANDARD" => Ok(PermissionProfile::Standard),
        "FULL_CONTROL" => Ok(PermissionProfile::FullControl),
        _ => anyhow::bail!("invalid permission profile"),
    }
}

/// Verify exact signed bytes with an independently trusted owner key.
/// The returned value is the ONLY operation eligible for subsequent local
/// authorization and atomic replay consumption. This alone never dispatches.
pub fn verify_job(
    envelope: &Value,
    public_key: &[u8; 32],
    device_id: &str,
    audience: &str,
    now: i64,
    maximum_profile: PermissionProfile,
) -> Result<Value> {
    let fields = envelope.as_object().context("invalid job envelope")?;
    ensure!(
        fields.len() == 2
            && fields.contains_key("payload_b64")
            && fields.contains_key("signature_b64"),
        "invalid job envelope"
    );
    let bytes = decode(&envelope["payload_b64"], MAX_PAYLOAD)?;
    let signature = Signature::from_slice(&decode(&envelope["signature_b64"], 64)?)?;
    let key = VerifyingKey::from_bytes(public_key)?;
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(&bytes);
    key.verify_strict(&message, &signature)
        .context("invalid owner signature")?;
    let job = parse_strict(&bytes)?;
    let fields = job.as_object().context("invalid signed job")?;
    ensure!(
        fields.len() == FIELDS.len()
            && FIELDS.iter().all(|k| fields.contains_key(*k))
            && job["version"].as_i64() == Some(1),
        "invalid signed job"
    );
    let id = Regex::new(r"^[A-Za-z0-9_-]{1,128}$")?;
    ensure!(
        id.is_match(text(&job, "device_id")?) && id.is_match(text(&job, "execution_id")?),
        "invalid job identity"
    );
    let recipient = text(&job, "audience")?;
    ensure!(
        !recipient.is_empty()
            && recipient.chars().count() <= 256
            && recipient == audience
            && text(&job, "device_id")? == device_id,
        "wrong job recipient"
    );
    let nonce = text(&job, "nonce")?;
    ensure!(
        nonce.len() == 64
            && nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid nonce"
    );
    let tool = text(&job, "tool")?;
    ensure!(
        tool.len() <= 128 && Regex::new(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")?.is_match(tool),
        "invalid tool"
    );
    ensure!(job["arguments"].is_object(), "invalid arguments");
    let requested = profile(text(&job, "profile")?)?;
    ensure!(
        requested <= maximum_profile && is_allowed(requested, tool),
        "local permission denied"
    );
    let start = job["issued_at"].as_i64().context("invalid time")?;
    let end = job["expires_at"].as_i64().context("invalid time")?;
    ensure!(
        0 <= start && start <= now && now < end && end - start <= 60,
        "expired or future job"
    );
    Ok(job)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_owner_job_vectors() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../packages/protocol/owner-job-v1-vectors.json"
        ))
        .unwrap();
        let key: [u8; 32] = B64
            .decode(vectors["public_key_b64"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        for case in vectors["cases"].as_array().unwrap() {
            let result = verify_job(
                &case["envelope"],
                &key,
                "fixture-device",
                "fixture-controller",
                1020,
                PermissionProfile::Standard,
            );
            assert_eq!(
                result.is_ok(),
                case["accept"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
            if let Ok(job) = result {
                assert_eq!(job, case["expected"]);
            }
        }
    }
}
