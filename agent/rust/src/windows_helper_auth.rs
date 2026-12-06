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

const MAX_FRAME: usize = 4096;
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
