//! Authentication for the experimental Windows helper probe endpoint.
//!
//! This is deliberately not an elevated service or execution authorization.
//! The eventual service must independently verify the OS pipe peer, DACL,
//! protected key/policy files and local opt-in before using this layer.
use crate::helper::{canonical_bytes, normalized_helper_secret};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::json;
use sha2::Sha256;
use std::collections::HashMap;

pub(crate) const MAX_FRAME: usize = 4096;
const REPLAY_SECONDS: u64 = 60;
const MAX_NONCES: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeRequest {
    action: String,
    request_id: String,
    timestamp: u64,
    nonce: String,
    mac: String,
}

#[derive(Default)]
pub struct WindowsProbeGate {
    // Expiry is based on the signed timestamp, including future-skewed requests.
    nonces: HashMap<String, u64>,
    last_clock: Option<u64>,
}

impl WindowsProbeGate {
    /// Validate only a signed, fresh probe. The caller MUST first establish
    /// local OS peer authorization; a successful return grants no execution.
    /// Keep one gate per service lifetime, not per pipe connection.
    pub fn authenticate_probe(
        &mut self,
        frame: &[u8],
        secret: &[u8],
        now: u64,
    ) -> Result<(), &'static str> {
        if frame.len() > MAX_FRAME || frame.is_empty() {
            return Err("invalid_frame");
        }
        let request: ProbeRequest = serde_json::from_slice(frame).map_err(|_| "invalid_request")?;
        if request.action != "probe" {
            return Err("unsupported_action");
        }
        if uuid::Uuid::parse_str(&request.request_id).is_err()
            || request.nonce.len() != 32
            || !request.nonce.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err("invalid_request_identity");
        }
        if now.abs_diff(request.timestamp) > REPLAY_SECONDS {
            return Err("stale_request");
        }
        if self.last_clock.is_some_and(|last| now < last) {
            return Err("clock_regression");
        }
        let expiry = request
            .timestamp
            .checked_add(REPLAY_SECONDS)
            .ok_or("invalid_timestamp")?;
        let key = normalized_helper_secret(secret);
        if key.len() < 32 {
            return Err("invalid_key");
        }
        if request.mac.len() != 64
            || !request
                .mac
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid_mac");
        }
        let signature = hex::decode(&request.mac).map_err(|_| "invalid_mac")?;
        let payload = json!({
            "action": request.action,
            "request_id": request.request_id,
            "timestamp": request.timestamp,
            "nonce": request.nonce,
        });
        let canonical = canonical_bytes(&payload).map_err(|_| "invalid_request")?;
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| "invalid_key")?;
        mac.update(&canonical);
        mac.verify_slice(&signature).map_err(|_| "invalid_mac")?;

        // Never evict a still-valid nonce merely because the table is full.
        // On clock rollback, fail closed rather than reopening replay windows.
        self.last_clock = Some(now);
        self.nonces.retain(|_, expires| *expires >= now);
        if self.nonces.contains_key(&request.nonce) {
            return Err("replayed_nonce");
        }
        if self.nonces.len() >= MAX_NONCES {
            return Err("replay_cache_full");
        }
        self.nonces.insert(request.nonce, expiry);
        Ok(())
    }
}

const REPLY_DOMAIN: &[u8] = b"commandcore-windows-probe-response-v1\n";

fn reply_payload(request_id: &str, nonce: &str) -> serde_json::Value {
    json!({
        "type": "probe",
        "available": false,
        "max_permission_profile": "STANDARD",
        "helper_version": env!("CARGO_PKG_VERSION"),
        "request_id": request_id,
        "nonce": nonce,
    })
}

fn reply_mac(payload: &serde_json::Value, secret: &[u8]) -> Result<Hmac<Sha256>, &'static str> {
    let secret = normalized_helper_secret(secret);
    if secret.len() < 32 {
        return Err("invalid_key");
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|_| "invalid_key")?;
    mac.update(REPLY_DOMAIN);
    mac.update(&canonical_bytes(payload).map_err(|_| "invalid_reply")?);
    Ok(mac)
}

/// Called only after the same request passed peer and replay authentication.
pub(crate) fn sign_probe_reply(frame: &[u8], secret: &[u8]) -> Result<Vec<u8>, &'static str> {
    let request: ProbeRequest = serde_json::from_slice(frame).map_err(|_| "invalid_request")?;
    let mut payload = reply_payload(&request.request_id, &request.nonce);
    payload["mac"] = json!(hex::encode(
        reply_mac(&payload, secret)?.finalize().into_bytes()
    ));
    let mut bytes = serde_json::to_vec(&payload).map_err(|_| "invalid_reply")?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeReply {
    #[serde(rename = "type")]
    kind: String,
    available: bool,
    max_permission_profile: String,
    helper_version: String,
    request_id: String,
    nonce: String,
    mac: String,
}

/// Response authentication is symmetric key possession, not attestation of a
/// signed SYSTEM service. Even a valid reply must never advertise elevation.
pub(crate) fn verify_probe_reply(
    frame: &[u8],
    request: &serde_json::Value,
    secret: &[u8],
) -> Result<serde_json::Value, &'static str> {
    if frame.is_empty() || frame.len() > MAX_FRAME {
        return Err("invalid_reply");
    }
    let reply: ProbeReply = serde_json::from_slice(frame).map_err(|_| "invalid_reply")?;
    if reply.kind != "probe"
        || reply.available
        || reply.max_permission_profile != "STANDARD"
        || reply.helper_version != env!("CARGO_PKG_VERSION")
        || Some(reply.request_id.as_str()) != request["request_id"].as_str()
        || Some(reply.nonce.as_str()) != request["nonce"].as_str()
        || reply.mac.len() != 64
    {
        return Err("invalid_reply");
    }
    let payload = reply_payload(&reply.request_id, &reply.nonce);
    let signature = hex::decode(&reply.mac).map_err(|_| "invalid_reply")?;
    reply_mac(&payload, secret)?
        .verify_slice(&signature)
        .map_err(|_| "invalid_reply")?;
    Ok(payload)
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";
    const NOW: u64 = 1_700_000_000;

    fn signed(action: &str, timestamp: u64, nonce: &str) -> Value {
        let mut payload = json!({
            "action": action,
            "request_id": "00000000-0000-4000-8000-000000000008",
            "timestamp": timestamp,
            "nonce": nonce,
        });
        let mut mac = Hmac::<Sha256>::new_from_slice(KEY).unwrap();
        mac.update(&canonical_bytes(&payload).unwrap());
        payload["mac"] = json!(hex::encode(mac.finalize().into_bytes()));
        payload
    }

    fn frame(payload: &Value) -> Vec<u8> {
        serde_json::to_vec(payload).unwrap()
    }

    fn nonce(n: usize) -> String {
        format!("{n:032}")
    }

    #[test]
    fn windows_helper_probe_reply_is_bound_and_cannot_advertise_elevation() {
        let request = signed("probe", NOW, &nonce(1));
        let reply = sign_probe_reply(&frame(&request), KEY).unwrap();
        let verified = verify_probe_reply(&reply, &request, KEY).unwrap();
        assert_eq!(verified["available"], false);
        assert_eq!(verified["max_permission_profile"], "STANDARD");
        assert!(verify_probe_reply(&reply, &signed("probe", NOW, &nonce(2)), KEY).is_err());
        assert!(verify_probe_reply(&reply, &request, &[7; 32]).is_err());
        let original: Value = serde_json::from_slice(&reply).unwrap();
        for (field, value) in [
            ("available", json!(true)),
            ("max_permission_profile", json!("FULL_CONTROL")),
            ("helper_version", json!("untrusted")),
            ("mac", json!("0".repeat(64))),
        ] {
            let mut altered = original.clone();
            altered[field] = value;
            assert!(verify_probe_reply(&frame(&altered), &request, KEY).is_err());
        }
        let duplicate = format!(
            r#"{{"available":false,{}"#,
            serde_json::to_string(&original)
                .unwrap()
                .trim_start_matches('{')
        );
        assert!(verify_probe_reply(duplicate.as_bytes(), &request, KEY).is_err());
    }

    #[test]
    fn windows_helper_probe_authentication_and_replay() {
        let mut gate = WindowsProbeGate::default();
        let request = frame(&signed("probe", NOW, &nonce(1)));
        assert_eq!(gate.authenticate_probe(&request, KEY, NOW), Ok(()));
        assert_eq!(
            gate.authenticate_probe(&request, KEY, NOW),
            Err("replayed_nonce")
        );
        let future = frame(&signed("probe", NOW + 60, &nonce(2)));
        assert_eq!(gate.authenticate_probe(&future, KEY, NOW), Ok(()));
        assert_eq!(
            gate.authenticate_probe(&future, KEY, NOW + 61),
            Err("replayed_nonce")
        );
        assert_eq!(
            gate.authenticate_probe(&future, KEY, NOW + 120),
            Err("replayed_nonce")
        );
        assert_eq!(
            gate.authenticate_probe(&future, KEY, NOW + 121),
            Err("stale_request")
        );
        let fresh = frame(&signed("probe", NOW + 119, &nonce(3)));
        assert_eq!(
            gate.authenticate_probe(&fresh, KEY, NOW + 119),
            Err("clock_regression")
        );
    }

    #[test]
    fn windows_helper_probe_rejects_malformed_and_unauthorized_requests() {
        let mut gate = WindowsProbeGate::default();
        let request = signed("probe", NOW, &nonce(1));
        let mut tampered = request.clone();
        tampered["nonce"] = json!(nonce(2));
        assert_eq!(
            gate.authenticate_probe(&frame(&tampered), KEY, NOW),
            Err("invalid_mac")
        );
        assert_eq!(
            gate.authenticate_probe(&frame(&request), b"wrong key", NOW),
            Err("invalid_key")
        );
        assert_eq!(
            gate.authenticate_probe(&frame(&request), &[7; 32], NOW),
            Err("invalid_mac")
        );
        for action in ["execute", "cancel", "unknown"] {
            assert_eq!(
                gate.authenticate_probe(&frame(&signed(action, NOW, &nonce(1))), KEY, NOW),
                Err("unsupported_action")
            );
        }
        let mut extra = request.clone();
        extra["tool"] = json!("shell.exec");
        assert_eq!(
            gate.authenticate_probe(&frame(&extra), KEY, NOW),
            Err("invalid_request")
        );
        let duplicate = format!(
            r#"{{"action":"probe",{}"#,
            serde_json::to_string(&request)
                .unwrap()
                .trim_start_matches('{')
        );
        assert_eq!(
            gate.authenticate_probe(duplicate.as_bytes(), KEY, NOW),
            Err("invalid_request")
        );
        assert_eq!(
            gate.authenticate_probe(&vec![b' '; MAX_FRAME + 1], KEY, NOW),
            Err("invalid_frame")
        );
        assert_eq!(
            gate.authenticate_probe(&frame(&signed("probe", NOW - 61, &nonce(1))), KEY, NOW),
            Err("stale_request")
        );
        assert_eq!(
            gate.authenticate_probe(&frame(&signed("probe", NOW + 61, &nonce(1))), KEY, NOW),
            Err("stale_request")
        );
        // Rejected requests do not poison the cache.
        assert_eq!(gate.authenticate_probe(&frame(&request), KEY, NOW), Ok(()));
    }

    #[test]
    fn windows_helper_probe_cache_saturation_fails_closed() {
        let mut gate = WindowsProbeGate::default();
        for n in 0..MAX_NONCES {
            gate.authenticate_probe(&frame(&signed("probe", NOW, &nonce(n))), KEY, NOW)
                .unwrap();
        }
        let overflow = frame(&signed("probe", NOW, &nonce(MAX_NONCES)));
        assert_eq!(
            gate.authenticate_probe(&overflow, KEY, NOW),
            Err("replay_cache_full")
        );
        assert_eq!(
            gate.authenticate_probe(&frame(&signed("probe", NOW, &nonce(0))), KEY, NOW),
            Err("replayed_nonce")
        );
        let fresh = frame(&signed("probe", NOW + 61, &nonce(MAX_NONCES)));
        assert_eq!(gate.authenticate_probe(&fresh, KEY, NOW + 61), Ok(()));
        assert_eq!(gate.nonces.len(), 1);
    }
}
