//! Independent owner authorization primitives for a future privileged helper.
//! No process launch or network dispatch. The caller must supply a locally
//! trusted key, recipient, local policy, and a pre-provisioned protected file.
use crate::{owner_job::verify_job, policy::PermissionProfile};
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
};

const HEADER: &[u8] = b"commandcore-owner-job-ledger-v1\n";
const MAX_RECORDS: usize = 16_384;
const RECORD_BYTES: usize = 129; // two lowercase SHA256 digests plus newline
const MAX_LEDGER: usize = HEADER.len() + MAX_RECORDS * RECORD_BYTES;

/// Immutable operation reconstructed from an independently verified owner signature.
/// No public constructor or deserializer exists: unsigned transport JSON must
/// pass the signature, recipient, profile, time and exact-operation checks first.
/// This does not grant execution authority or replace the local protected policy.
///
/// A verified operation can be supplied to the replay ledger:
/// ```no_run
/// use commandcore_agent_rust::helper_owner_job::{consume_verified_job, VerifiedHelperJob};
/// fn consume(file: &mut std::fs::File, job: &VerifiedHelperJob) -> anyhow::Result<()> {
///     consume_verified_job(file, job, || 1020)
/// }
/// ```
///
/// A raw JSON value cannot be passed to the replay ledger:
/// ```compile_fail
/// use commandcore_agent_rust::helper_owner_job::consume_verified_job;
/// # fn example(file: &mut std::fs::File) {
/// let unverified = serde_json::json!({});
/// let _ = consume_verified_job(file, &unverified, || 1020);
/// # }
/// ```
pub struct VerifiedHelperJob {
    job: Value,
}

impl VerifiedHelperJob {
    /// The tool from the signed payload, not the outer request.
    pub fn tool(&self) -> &str {
        self.job["tool"].as_str().expect("verified tool")
    }

    /// The immutable arguments from the signed payload.
    pub fn arguments(&self) -> &Value {
        &self.job["arguments"]
    }
}

/// The authorized operation is reconstructed from independently signed bytes.
/// No interpretation of unsigned transport arguments is permitted.
pub fn verify_helper_job(
    request: &Value,
    public_key: &[u8; 32],
    device_id: &str,
    audience: &str,
    now: i64,
    maximum_profile: PermissionProfile,
) -> Result<VerifiedHelperJob> {
    ensure!(
        request["action"] == "execute" && request["permission_profile"] == "FULL_CONTROL",
        "unexpected helper operation"
    );
    let job = verify_job(
        &request["owner_job"],
        public_key,
        device_id,
        audience,
        now,
        maximum_profile,
    )?;
    ensure!(
        job["profile"] == "FULL_CONTROL"
            && job["execution_id"] == request["execution_id"]
            && job["tool"] == request["tool"]
            && job["arguments"] == request["arguments"],
        "signed job does not match helper request"
    );
    Ok(VerifiedHelperJob { job })
}

fn identity_digest(job: &Value, field: &str) -> Result<String> {
    let device = job["device_id"].as_str().context("device missing")?;
    let audience = job["audience"].as_str().context("audience missing")?;
    let value = job[field].as_str().context("identity missing")?;
    // JSON array encodes unambiguous field boundaries; include a domain
    // so execution IDs cannot be mistaken for nonces.
    let bytes = serde_json::to_vec(&serde_json::json!([field, device, audience, value]))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

/// Provision a ledger on a newly created, empty file only. The caller must
/// create it exclusively in an independently protected local directory.
pub fn initialize_new_ledger(file: &mut File) -> Result<()> {
    file.try_lock()?;
    let result = (|| {
        ensure!(file.metadata()?.len() == 0, "refuse resetting ledger");
        file.seek(SeekFrom::Start(0))?;
        file.write_all(HEADER)?;
        file.sync_all()?;
        Ok(())
    })();
    file.unlock()?;
    result
}

// Called only under the ledger lock. Validate the entire file, including
// uniqueness of both identities, before interpreting any individual entry.
fn read_validated_ledger(file: &mut File) -> Result<Vec<u8>> {
    ensure!(file.metadata()?.len() <= MAX_LEDGER as u64, "ledger full");
    file.seek(SeekFrom::Start(0))?;
    let mut contents = Vec::new();
    (&mut *file)
        .take((MAX_LEDGER + 1) as u64)
        .read_to_end(&mut contents)?;
    ensure!(contents.len() <= MAX_LEDGER, "ledger full");
    let records = contents
        .strip_prefix(HEADER)
        .context("invalid ledger header")?;
    ensure!(records.len().is_multiple_of(RECORD_BYTES), "torn ledger");
    let mut nonces = HashSet::new();
    let mut executions = HashSet::new();
    for record in records.as_chunks::<RECORD_BYTES>().0 {
        ensure!(
            record[128] == b'\n'
                && record[..128]
                    .iter()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)),
            "invalid ledger record"
        );
        ensure!(
            nonces.insert(&record[..64]) && executions.insert(&record[64..128]),
            "duplicate ledger record"
        );
    }
    Ok(contents)
}

/// Verify evidence of a previously consumed exact identity pair without
/// modifying the file. This is evidence for a disposable restart fixture,
/// not authorization to execute a job. The caller must independently verify
/// the signed job and the protected ledger handle before invoking it.
pub fn verify_consumed_job(file: &mut File, job: &VerifiedHelperJob) -> Result<()> {
    let job = &job.job;
    let nonce = identity_digest(job, "nonce")?;
    let execution = identity_digest(job, "execution_id")?;
    file.try_lock()?;
    let result = (|| {
        let contents = read_validated_ledger(file)?;
        let records = &contents[HEADER.len()..];
        ensure!(
            records
                .as_chunks::<RECORD_BYTES>()
                .0
                .iter()
                .any(|record| &record[..64] == nonce.as_bytes()
                    && &record[64..128] == execution.as_bytes()),
            "exact owner job not previously consumed"
        );
        Ok(())
    })();
    file.unlock()?;
    result
}

/// Consume both signed identities in one durable, exclusive transaction.
/// Call ONLY with a result of verify_helper_job and an independently checked
/// writable file handle. Missing, malformed, full or torn ledgers fail closed;
/// this routine never creates, truncates, repairs or expires entries.
pub fn consume_verified_job(
    file: &mut File,
    job: &VerifiedHelperJob,
    now: impl FnOnce() -> i64,
) -> Result<()> {
    let job = &job.job;
    let nonce = identity_digest(job, "nonce")?;
    let execution = identity_digest(job, "execution_id")?;
    let issued = job["issued_at"].as_i64().context("missing issue time")?;
    let expires = job["expires_at"].as_i64().context("missing expiry")?;
    // Non-blocking OS lock prevents an unbounded wait in the helper.
    file.try_lock()?;
    let result = (|| {
        let contents = read_validated_ledger(file)?;
        let records = &contents[HEADER.len()..];
        ensure!(records.len() / RECORD_BYTES < MAX_RECORDS, "ledger full");
        ensure!(
            !records
                .as_chunks::<RECORD_BYTES>()
                .0
                .iter()
                .any(|record| &record[..64] == nonce.as_bytes()
                    || &record[64..128] == execution.as_bytes()),
            "owner job already consumed"
        );
        let current = now();
        ensure!(
            0 <= issued && issued <= current && current < expires,
            "owner job expired"
        );
        file.seek(SeekFrom::End(0))?;
        file.write_all(format!("{nonce}{execution}\n").as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    file.unlock()?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;
    use std::fs::OpenOptions;

    fn signed_request(nonce: &str, execution: &str, profile: &str) -> (Value, [u8; 32]) {
        let key = SigningKey::from_bytes(&[7; 32]);
        let job = json!({
            "version": 1, "device_id": "fixture-device", "audience": "fixture-controller",
            "execution_id": execution, "nonce": nonce, "issued_at": 1000, "expires_at": 1060,
            "profile": profile, "tool": "fs.read", "arguments": {"path":"fixture"}
        });
        let payload = serde_json::to_vec(&job).unwrap();
        let mut message = crate::owner_job::DOMAIN.to_vec();
        message.extend_from_slice(&payload);
        let signature = key.sign(&message);
        (
            json!({
                "action":"execute", "permission_profile":"FULL_CONTROL",
                "execution_id":execution,"tool":"fs.read","arguments":{"path":"fixture"},
                "owner_job":{"payload_b64":B64.encode(payload),"signature_b64":B64.encode(signature.to_bytes())}
            }),
            key.verifying_key().to_bytes(),
        )
    }

    fn checked(request: &Value, key: &[u8; 32]) -> Result<VerifiedHelperJob> {
        verify_helper_job(
            request,
            key,
            "fixture-device",
            "fixture-controller",
            1020,
            PermissionProfile::FullControl,
        )
    }

    #[test]
    fn helper_requires_exact_independently_signed_operation() {
        let (request, key) = signed_request(&"a".repeat(64), "execution-1", "FULL_CONTROL");
        assert!(checked(&request, &key).is_ok());
        for (field, value) in [
            ("action", json!("cancel")),
            ("permission_profile", json!("STANDARD")),
            ("execution_id", json!("different")),
            ("tool", json!("fs.write")),
            ("arguments", json!({"path":"different"})),
        ] {
            let mut altered = request.clone();
            altered[field] = value;
            assert!(checked(&altered, &key).is_err());
        }
        assert!(checked(&request, &[9; 32]).is_err());
        let (standard, key) = signed_request(&"a".repeat(64), "execution-1", "STANDARD");
        assert!(checked(&standard, &key).is_err());
        assert!(verify_helper_job(
            &request,
            &key,
            "other",
            "fixture-controller",
            1020,
            PermissionProfile::FullControl
        )
        .is_err());
        assert!(verify_helper_job(
            &request,
            &key,
            "fixture-device",
            "fixture-controller",
            1020,
            PermissionProfile::Standard
        )
        .is_err());
    }

    #[test]
    fn replay_rejected_after_reopen_and_identity_substitution() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("ledger");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        initialize_new_ledger(&mut file).unwrap();
        let (request, key) = signed_request(&"a".repeat(64), "execution-1", "FULL_CONTROL");
        let job = checked(&request, &key).unwrap();
        consume_verified_job(&mut file, &job, || 1020).unwrap();
        drop(file);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        assert!(initialize_new_ledger(&mut file).is_err());
        assert!(consume_verified_job(&mut file, &job, || 1021).is_err());
        for (nonce, execution) in [("a", "execution-2"), ("b", "execution-1")] {
            let (request, key) = signed_request(&nonce.repeat(64), execution, "FULL_CONTROL");
            assert!(
                consume_verified_job(&mut file, &checked(&request, &key).unwrap(), || 1021)
                    .is_err()
            );
        }
        let (request, key) = signed_request(&"b".repeat(64), "execution-2", "FULL_CONTROL");
        let next = checked(&request, &key).unwrap();
        assert!(consume_verified_job(&mut file, &next, || 1060).is_err());
        consume_verified_job(&mut file, &next, || 1021).unwrap();
    }

    #[test]
    fn competing_handles_cannot_consume_or_reset_a_locked_ledger() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("ledger");
        let mut first = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        initialize_new_ledger(&mut first).unwrap();
        let mut second = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let (request, key) = signed_request(&"a".repeat(64), "execution-1", "FULL_CONTROL");
        let job = checked(&request, &key).unwrap();

        // Independent file handles contend for the same OS lock.
        first.try_lock().unwrap();
        assert!(consume_verified_job(&mut second, &job, || 1020).is_err());
        assert!(initialize_new_ledger(&mut second).is_err());
        first.unlock().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), HEADER);
        consume_verified_job(&mut second, &job, || 1020).unwrap();
        let consumed = std::fs::read(&path).unwrap();
        assert!(consume_verified_job(&mut first, &job, || 1020).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), consumed);
    }

    #[test]
    fn malformed_duplicate_and_capacity_limited_ledgers_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("ledger");
        let (request, key) = signed_request(&"a".repeat(64), "execution-1", "FULL_CONTROL");
        let job = checked(&request, &key).unwrap();
        let record = format!("{:064x}{:064x}\n", 1, 2);
        let repeated_nonce = format!("{:064x}{:064x}\n", 1, 3);
        let repeated_execution = format!("{:064x}{:064x}\n", 4, 2);
        let mut invalid_hex = record.as_bytes().to_vec();
        invalid_hex[0] = b'G';
        let mut invalid_terminator = record.as_bytes().to_vec();
        invalid_terminator[128] = b' ';
        let mut full = Vec::with_capacity(MAX_LEDGER);
        full.extend_from_slice(HEADER);
        for i in 0..MAX_RECORDS {
            full.extend_from_slice(format!("{i:064x}{i:064x}\n").as_bytes());
        }
        assert_eq!(full.len(), MAX_LEDGER);
        for bytes in [
            [HEADER, invalid_hex.as_slice()].concat(),
            [HEADER, invalid_terminator.as_slice()].concat(),
            [HEADER, record.as_bytes(), repeated_nonce.as_bytes()].concat(),
            [HEADER, record.as_bytes(), repeated_execution.as_bytes()].concat(),
            full.clone(),
            [full.as_slice(), b"x"].concat(),
        ] {
            std::fs::write(&path, &bytes).unwrap();
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            assert!(consume_verified_job(&mut file, &job, || 1020).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    #[test]
    fn restart_evidence_requires_exact_pair_and_never_consumes() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("ledger");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        initialize_new_ledger(&mut file).unwrap();
        let (request, key) = signed_request(&"a".repeat(64), "execution-1", "FULL_CONTROL");
        let job = checked(&request, &key).unwrap();
        assert!(verify_consumed_job(&mut file, &job).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), HEADER);
        consume_verified_job(&mut file, &job, || 1020).unwrap();
        let (other, key) = signed_request(&"b".repeat(64), "execution-2", "FULL_CONTROL");
        consume_verified_job(&mut file, &checked(&other, &key).unwrap(), || 1020).unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(verify_consumed_job(&mut file, &job).is_ok());
        for (nonce, execution) in [
            ("a", "execution-2"),
            ("b", "execution-1"),
            ("c", "execution-3"),
        ] {
            let (request, key) = signed_request(&nonce.repeat(64), execution, "FULL_CONTROL");
            assert!(verify_consumed_job(&mut file, &checked(&request, &key).unwrap()).is_err());
        }
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let malformed = [before.as_slice(), b"torn"].concat();
        std::fs::write(&path, &malformed).unwrap();
        assert!(verify_consumed_job(&mut file, &job).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), malformed);
    }

    #[test]
    fn invalid_or_torn_ledger_is_never_repaired() {
        let (request, key) = signed_request(&"a".repeat(64), "execution-1", "FULL_CONTROL");
        let job = checked(&request, &key).unwrap();
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("ledger");
        for bytes in [
            b"".as_slice(),
            b"wrong",
            b"commandcore-owner-job-ledger-v1\npartial",
        ] {
            std::fs::write(&path, bytes).unwrap();
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            assert!(consume_verified_job(&mut file, &job, || 1020).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }
}
