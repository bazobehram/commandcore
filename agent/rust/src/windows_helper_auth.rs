//! Authentication for the experimental Windows helper probe endpoint.
//!
//! This is deliberately not an elevated service or execution authorization.
//! The eventual service must independently verify the OS pipe peer, DACL,
//! protected key/policy files and local opt-in before using this layer.
use crate::helper::{canonical_bytes, normalized_helper_secret};
use crate::{
    helper_owner_job::{consume_verified_job, verify_helper_job, VerifiedHelperJob},
    owner_job::parse_strict,
    policy::PermissionProfile,
};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;
use std::fs::File;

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

/// Locally trusted admission inputs, never reconstructed from an IPC frame.
pub struct ExecuteAdmissionTrust<'a> {
    pub transport_secret: &'a [u8],
    pub owner_key: &'a [u8; 32],
    pub device_id: &'a str,
    pub audience: &'a str,
    pub maximum_profile: PermissionProfile,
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
        let payload = json!({
            "action": request.action, "request_id": request.request_id,
            "timestamp": request.timestamp, "nonce": request.nonce, "mac": request.mac,
        });
        self.authenticate_payload(&payload, secret, now)?;
        Ok(())
    }

    // One service-lifetime gate must be shared by probes and admissions.
    fn authenticate_payload(
        &mut self,
        payload: &Value,
        secret: &[u8],
        now: u64,
    ) -> Result<(), &'static str> {
        let request_id = payload["request_id"]
            .as_str()
            .ok_or("invalid_request_identity")?;
        let nonce = payload["nonce"]
            .as_str()
            .ok_or("invalid_request_identity")?;
        let timestamp = payload["timestamp"].as_u64().ok_or("invalid_timestamp")?;
        let signature = payload["mac"].as_str().ok_or("invalid_mac")?;
        if uuid::Uuid::parse_str(request_id).is_err()
            || nonce.len() != 32
            || !nonce.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err("invalid_request_identity");
        }
        if now.abs_diff(timestamp) > REPLAY_SECONDS {
            return Err("stale_request");
        }
        if self.last_clock.is_some_and(|last| now < last) {
            return Err("clock_regression");
        }
        let expiry = timestamp
            .checked_add(REPLAY_SECONDS)
            .ok_or("invalid_timestamp")?;
        let key = normalized_helper_secret(secret);
        if key.len() < 32 {
            return Err("invalid_key");
        }
        if signature.len() != 64
            || !signature
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid_mac");
        }
        let signature = hex::decode(signature).map_err(|_| "invalid_mac")?;
        let canonical = canonical_bytes(payload).map_err(|_| "invalid_request")?;
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| "invalid_key")?;
        mac.update(&canonical);
        mac.verify_slice(&signature).map_err(|_| "invalid_mac")?;
        self.last_clock = Some(now);
        self.nonces.retain(|_, expires| *expires >= now);
        if self.nonces.contains_key(nonce) {
            return Err("replayed_nonce");
        }
        if self.nonces.len() >= MAX_NONCES {
            return Err("replay_cache_full");
        }
        self.nonces.insert(nonce.to_owned(), expiry);
        Ok(())
    }

    /// Experimental admission only; never dispatches or authorizes execution.
    /// The caller must independently authenticate the pipe peer, protect the
    /// transport secret and owner key, enforce local opt-in and policy, and
    /// verify that `ledger` is the correct independently protected, writable,
    /// pre-provisioned file handle. Share this gate across all connections and
    /// probes for the service lifetime; serialize access and use a trusted clock.
    /// An authenticated nonce is spent even if owner or ledger checks fail.
    /// A ledger write or sync error may also leave a consumed or torn record.
    pub fn admit_execute(
        &mut self,
        frame: &[u8],
        trust: &ExecuteAdmissionTrust<'_>,
        ledger: &mut File,
        clock: impl FnMut() -> i64,
    ) -> Result<VerifiedHelperJob, &'static str> {
        self.admit_execute_checked(frame, trust, ledger, clock, |_| true)
    }

    /// Candidate diagnostic admission. The independently signed operation is
    /// restricted before the durable ledger is touched.
    pub fn admit_diagnostic(
        &mut self,
        frame: &[u8],
        trust: &ExecuteAdmissionTrust<'_>,
        ledger: &mut File,
        clock: impl FnMut() -> i64,
    ) -> Result<VerifiedHelperJob, &'static str> {
        self.admit_execute_checked(frame, trust, ledger, clock, |job| {
            job.tool() == "system.info" && job.arguments() == &json!({})
        })
    }

    fn admit_execute_checked(
        &mut self,
        frame: &[u8],
        trust: &ExecuteAdmissionTrust<'_>,
        ledger: &mut File,
        mut clock: impl FnMut() -> i64,
        allowed: impl FnOnce(&VerifiedHelperJob) -> bool,
    ) -> Result<VerifiedHelperJob, &'static str> {
        if frame.is_empty() || frame.len() > MAX_FRAME {
            return Err("invalid_frame");
        }
        let request = parse_strict(frame).map_err(|_| "invalid_request")?;
        let fields = request.as_object().ok_or("invalid_request")?;
        const FIELDS: [&str; 10] = [
            "action",
            "request_id",
            "timestamp",
            "nonce",
            "mac",
            "execution_id",
            "permission_profile",
            "tool",
            "arguments",
            "owner_job",
        ];
        if fields.len() != FIELDS.len()
            || !FIELDS.iter().all(|field| fields.contains_key(*field))
            || request["action"] != "execute"
        {
            return Err("invalid_request");
        }
        let now = clock();
        let transport_now = u64::try_from(now).map_err(|_| "invalid_timestamp")?;
        self.authenticate_payload(&request, trust.transport_secret, transport_now)?;
        let job = verify_helper_job(
            &request,
            trust.owner_key,
            trust.device_id,
            trust.audience,
            now,
            trust.maximum_profile,
        )
        .map_err(|_| "invalid_owner_job")?;
        if !allowed(&job) {
            return Err("unsupported_operation");
        }
        let timestamp = request["timestamp"].as_u64().ok_or("invalid_timestamp")?;
        consume_verified_job(ledger, &job, || {
            let current = clock();
            // Recheck time inside the ledger lock, including the transport
            // validity window and regression since initial authentication.
            if current < now {
                return -1;
            }
            let Ok(current_seconds) = u64::try_from(current) else {
                return -1;
            };
            self.last_clock = Some(current_seconds);
            if current_seconds.abs_diff(timestamp) > REPLAY_SECONDS {
                return -1;
            }
            current
        })
        .map_err(|_| "invalid_ledger")?;
        Ok(job)
    }
}

/// Authenticate the bounded candidate diagnostic response to the exact request.
/// This is only meaningful after peer, policy and owner admission succeed.
pub fn sign_diagnostic_reply(frame: &[u8], secret: &[u8]) -> Result<Vec<u8>, &'static str> {
    use sha2::Digest;
    if frame.is_empty() || frame.len() > MAX_FRAME {
        return Err("invalid_frame");
    }
    let request = parse_strict(frame).map_err(|_| "invalid_request")?;
    if request["action"] != "execute"
        || request["tool"] != "system.info"
        || request["arguments"] != json!({})
    {
        return Err("unsupported_operation");
    }
    let key = normalized_helper_secret(secret);
    if key.len() < 32 {
        return Err("invalid_key");
    }
    let digest = hex::encode(Sha256::digest(frame));
    let mut payload = json!({"type":"diagnostic", "request_sha256":digest,
        "service_state":"running", "operation":"system.info"});
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| "invalid_key")?;
    mac.update(b"commandcore-windows-diagnostic-response-v1\n");
    mac.update(&canonical_bytes(&payload).map_err(|_| "invalid_reply")?);
    payload["mac"] = json!(hex::encode(mac.finalize().into_bytes()));
    let mut bytes = serde_json::to_vec(&payload).map_err(|_| "invalid_reply")?;
    bytes.push(b'\n');
    Ok(bytes)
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

    fn execute_request() -> (Value, [u8; 32]) {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[7; 32]);
        let job = json!({"version":1,"device_id":"device","audience":"controller",
            "execution_id":"execution-1","nonce":"a".repeat(64),
            "issued_at":NOW-1,"expires_at":NOW+30,"profile":"FULL_CONTROL",
            "tool":"fs.read","arguments":{"nested":{"path":"fixture"}}});
        let bytes = serde_json::to_vec(&job).unwrap();
        let mut message = crate::owner_job::DOMAIN.to_vec();
        message.extend_from_slice(&bytes);
        let envelope = json!({"payload_b64":STANDARD.encode(&bytes),
            "signature_b64":STANDARD.encode(key.sign(&message).to_bytes())});
        let mut request = json!({"action":"execute", "request_id":"00000000-0000-4000-8000-000000000008",
            "timestamp":NOW, "nonce":nonce(1), "execution_id":"execution-1",
            "permission_profile":"FULL_CONTROL", "tool":"fs.read",
            "arguments":{"nested":{"path":"fixture"}}, "owner_job":envelope});
        sign_execute(&mut request);
        (request, key.verifying_key().to_bytes())
    }

    fn sign_execute(request: &mut Value) {
        let mut mac = Hmac::<Sha256>::new_from_slice(KEY).unwrap();
        mac.update(&canonical_bytes(request).unwrap());
        request["mac"] = json!(hex::encode(mac.finalize().into_bytes()));
    }

    fn admit(
        gate: &mut WindowsProbeGate,
        request: &[u8],
        key: &[u8; 32],
        file: &mut File,
    ) -> Result<VerifiedHelperJob, &'static str> {
        gate.admit_execute(
            request,
            &ExecuteAdmissionTrust {
                transport_secret: KEY,
                owner_key: key,
                device_id: "device",
                audience: "controller",
                maximum_profile: PermissionProfile::FullControl,
            },
            file,
            || NOW as i64,
        )
    }

    #[test]
    fn execute_admission_requires_both_authentications_and_durable_consumption() {
        use std::fs::OpenOptions;
        let dir = tempfile::tempdir().unwrap();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(dir.path().join("ledger"))
            .unwrap();
        crate::helper_owner_job::initialize_new_ledger(&mut file).unwrap();
        let (request, key) = execute_request();
        let mut bad = request.clone();
        bad["mac"] = json!("0".repeat(64));
        assert!(admit(
            &mut WindowsProbeGate::default(),
            &frame(&bad),
            &key,
            &mut file
        )
        .is_err());
        for (field, value) in [
            ("permission_profile", json!("STANDARD")),
            ("arguments", json!({"nested":{"path":"other"}})),
            ("execution_id", json!("other")),
            ("tool", json!("fs.write")),
        ] {
            let mut altered = request.clone();
            altered[field] = value;
            sign_execute(&mut altered);
            assert!(admit(
                &mut WindowsProbeGate::default(),
                &frame(&altered),
                &key,
                &mut file
            )
            .is_err());
        }
        assert!(admit(
            &mut WindowsProbeGate::default(),
            &frame(&request),
            &[9; 32],
            &mut file
        )
        .is_err());
        assert!(WindowsProbeGate::default()
            .admit_execute(
                &frame(&request),
                &ExecuteAdmissionTrust {
                    transport_secret: KEY,
                    owner_key: &key,
                    device_id: "other",
                    audience: "controller",
                    maximum_profile: PermissionProfile::FullControl,
                },
                &mut file,
                || NOW as i64
            )
            .is_err());
        assert!(WindowsProbeGate::default()
            .admit_execute(
                &frame(&request),
                &ExecuteAdmissionTrust {
                    transport_secret: KEY,
                    owner_key: &key,
                    device_id: "device",
                    audience: "controller",
                    maximum_profile: PermissionProfile::Standard,
                },
                &mut file,
                || NOW as i64
            )
            .is_err());
        let mut gate = WindowsProbeGate::default();
        let job = admit(&mut gate, &frame(&request), &key, &mut file).unwrap();
        assert_eq!(job.tool(), "fs.read");
        assert_eq!(job.arguments(), &request["arguments"]);
        assert_eq!(
            admit(&mut gate, &frame(&request), &key, &mut file).err(),
            Some("replayed_nonce")
        );
        assert!(admit(
            &mut WindowsProbeGate::default(),
            &frame(&request),
            &key,
            &mut file
        )
        .is_err());
        // Re-signing the same owner job with a fresh transport nonce must not
        // bypass the durable ledger after a service restart.
        let mut renewed = request.clone();
        renewed["nonce"] = json!(nonce(2));
        sign_execute(&mut renewed);
        assert_eq!(
            admit(
                &mut WindowsProbeGate::default(),
                &frame(&renewed),
                &key,
                &mut file
            )
            .err(),
            Some("invalid_ledger")
        );
        let mut probe_gate = WindowsProbeGate::default();
        probe_gate
            .authenticate_probe(&frame(&signed("probe", NOW, &nonce(1))), KEY, NOW)
            .unwrap();
        assert_eq!(
            admit(&mut probe_gate, &frame(&request), &key, &mut file).err(),
            Some("replayed_nonce")
        );
    }

    #[test]
    fn diagnostic_rejects_other_signed_operations_before_ledger_consumption() {
        use std::fs::OpenOptions;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        crate::helper_owner_job::initialize_new_ledger(&mut file).unwrap();
        let before = std::fs::read(&path).unwrap();
        let (request, key) = execute_request();
        let trust = ExecuteAdmissionTrust {
            transport_secret: KEY,
            owner_key: &key,
            device_id: "device",
            audience: "controller",
            maximum_profile: PermissionProfile::FullControl,
        };
        assert_eq!(
            WindowsProbeGate::default()
                .admit_diagnostic(&frame(&request), &trust, &mut file, || NOW as i64)
                .err(),
            Some("unsupported_operation")
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(sign_diagnostic_reply(&frame(&request), KEY).is_err());
    }

    #[test]
    fn diagnostic_accepts_only_empty_signed_arguments_and_binds_reply() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use ed25519_dalek::{Signer, SigningKey};
        use std::fs::OpenOptions;
        let dir = tempfile::tempdir().unwrap();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(dir.path().join("ledger"))
            .unwrap();
        crate::helper_owner_job::initialize_new_ledger(&mut file).unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        let public = key.verifying_key().to_bytes();
        let trust = ExecuteAdmissionTrust {
            transport_secret: KEY,
            owner_key: &public,
            device_id: "device",
            audience: "controller",
            maximum_profile: PermissionProfile::FullControl,
        };
        let (mut request, _) = execute_request();
        let job = json!({"version":1,"device_id":"device","audience":"controller",
            "execution_id":"execution-1","nonce":"a".repeat(64),
            "issued_at":NOW-1,"expires_at":NOW+30,"profile":"FULL_CONTROL",
            "tool":"system.info","arguments":{}});
        let bytes = serde_json::to_vec(&job).unwrap();
        let mut message = crate::owner_job::DOMAIN.to_vec();
        message.extend_from_slice(&bytes);
        request["owner_job"] = json!({"payload_b64":STANDARD.encode(&bytes),
            "signature_b64":STANDARD.encode(key.sign(&message).to_bytes())});
        request["tool"] = json!("system.info");
        request["arguments"] = json!({});
        sign_execute(&mut request);
        let mut gate = WindowsProbeGate::default();
        gate.admit_diagnostic(&frame(&request), &trust, &mut file, || NOW as i64)
            .unwrap();
        let reply = sign_diagnostic_reply(&frame(&request), KEY).unwrap();
        let mut changed = request.clone();
        changed["nonce"] = json!(nonce(2));
        assert_ne!(reply, sign_diagnostic_reply(&frame(&changed), KEY).unwrap());
        assert!(gate
            .admit_diagnostic(&frame(&request), &trust, &mut file, || NOW as i64)
            .is_err());
    }

    #[test]
    fn execute_admission_rechecks_clock_inside_ledger_lock() {
        use std::fs::OpenOptions;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        crate::helper_owner_job::initialize_new_ledger(&mut file).unwrap();
        let initial = std::fs::read(&path).unwrap();
        let (request, key) = execute_request();
        let trust = ExecuteAdmissionTrust {
            transport_secret: KEY,
            owner_key: &key,
            device_id: "device",
            audience: "controller",
            maximum_profile: PermissionProfile::FullControl,
        };
        for second in [NOW as i64 - 1, NOW as i64 + 30, NOW as i64 + 61] {
            let mut times = [NOW as i64, second].into_iter();
            let mut gate = WindowsProbeGate::default();
            assert_eq!(
                gate.admit_execute(&frame(&request), &trust, &mut file, || times
                    .next()
                    .unwrap())
                    .err(),
                Some("invalid_ledger")
            );
            assert_eq!(std::fs::read(&path).unwrap(), initial);
        }
        assert!(admit(
            &mut WindowsProbeGate::default(),
            &frame(&request),
            &key,
            &mut file
        )
        .is_ok());
    }

    #[test]
    fn execute_admission_rejects_ambiguous_signed_arguments() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use ed25519_dalek::{Signer, SigningKey};
        use std::fs::OpenOptions;
        let dir = tempfile::tempdir().unwrap();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(dir.path().join("ledger"))
            .unwrap();
        crate::helper_owner_job::initialize_new_ledger(&mut file).unwrap();
        let (mut request, public_key) = execute_request();
        let payload = STANDARD
            .decode(request["owner_job"]["payload_b64"].as_str().unwrap())
            .unwrap();
        let payload = String::from_utf8(payload).unwrap().replace(
            "\"path\":\"fixture\"",
            "\"path\":\"fixture\",\"path\":\"fixture\"",
        );
        let mut message = crate::owner_job::DOMAIN.to_vec();
        message.extend_from_slice(payload.as_bytes());
        let key = SigningKey::from_bytes(&[7; 32]);
        request["owner_job"]["payload_b64"] = json!(STANDARD.encode(payload.as_bytes()));
        request["owner_job"]["signature_b64"] =
            json!(STANDARD.encode(key.sign(&message).to_bytes()));
        sign_execute(&mut request);
        assert_eq!(
            admit(
                &mut WindowsProbeGate::default(),
                &frame(&request),
                &public_key,
                &mut file
            )
            .err(),
            Some("invalid_owner_job")
        );
    }

    #[test]
    fn execute_admission_rejects_ambiguous_frames_and_invalid_ledger() {
        use std::fs::OpenOptions;
        let dir = tempfile::tempdir().unwrap();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(dir.path().join("ledger"))
            .unwrap();
        let (request, key) = execute_request();
        assert_eq!(
            admit(
                &mut WindowsProbeGate::default(),
                &frame(&request),
                &key,
                &mut file
            )
            .err(),
            Some("invalid_ledger")
        );
        let original = String::from_utf8(frame(&request)).unwrap();
        let duplicate = original.replacen("{", "{\"action\":\"execute\",", 1);
        let nested = original.replace(
            "\"path\":\"fixture\"",
            "\"path\":\"fixture\",\"path\":\"fixture\"",
        );
        let unknown = original.replacen("{", "{\"unknown\":true,", 1);
        let float = original.replace(
            &format!("\"timestamp\":{NOW}"),
            &format!("\"timestamp\":{NOW}.0"),
        );
        for invalid in [duplicate, nested, unknown, float] {
            assert_eq!(
                admit(
                    &mut WindowsProbeGate::default(),
                    invalid.as_bytes(),
                    &key,
                    &mut file
                )
                .err(),
                Some("invalid_request")
            );
        }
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
