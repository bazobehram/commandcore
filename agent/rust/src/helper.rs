use crate::{
    output::OutputSink,
    policy::{load_local_policy, PermissionProfile},
};
#[cfg(any(unix, all(windows, feature = "windows-helper-ipc-experimental")))]
use anyhow::Context;
use anyhow::{anyhow, Result};
#[cfg(any(unix, test, all(windows, feature = "windows-helper-ipc-experimental")))]
use hmac::{Hmac, Mac};
#[cfg(any(unix, all(windows, feature = "windows-helper-ipc-experimental")))]
use rand::{distributions::Alphanumeric, Rng};
#[cfg(any(unix, test, all(windows, feature = "windows-helper-ipc-experimental")))]
use serde_json::Map;
use serde_json::{json, Value};
#[cfg(any(unix, test, all(windows, feature = "windows-helper-ipc-experimental")))]
use sha2::Sha256;
#[cfg(any(unix, all(windows, feature = "windows-helper-ipc-experimental")))]
use std::time::{SystemTime, UNIX_EPOCH};
use std::{env, fs, path::PathBuf};

#[derive(Clone, Debug)]
pub struct HelperClient {
    pub socket_path: PathBuf,
    pub secret_path: PathBuf,
}

impl Default for HelperClient {
    fn default() -> Self {
        Self {
            socket_path: env::var("COMMANDCORE_HELPER_SOCKET")
                .map(PathBuf::from)
                .unwrap_or_else(|_| {
                    if cfg!(windows) {
                        PathBuf::from(r"\\.\pipe\CommandCorePrivilegedHelperV1")
                    } else {
                        PathBuf::from("/run/commandcore/helper.sock")
                    }
                }),
            secret_path: env::var("COMMANDCORE_HELPER_SECRET")
                .map(PathBuf::from)
                .unwrap_or_else(|_| {
                    if cfg!(windows) {
                        PathBuf::from(r"C:\ProgramData\CommandCore\helper.key")
                    } else {
                        PathBuf::from("/etc/commandcore/helper.key")
                    }
                }),
        }
    }
}

#[cfg(any(unix, test, all(windows, feature = "windows-helper-ipc-experimental")))]
fn canonicalize(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for key in keys {
                out.insert(key.clone(), canonicalize(&map[key]));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize).collect()),
        other => other.clone(),
    }
}

#[cfg(any(unix, test, all(windows, feature = "windows-helper-ipc-experimental")))]
pub(crate) fn canonical_bytes(payload: &Value) -> Result<Vec<u8>> {
    let mut body = payload.clone();
    if let Some(obj) = body.as_object_mut() {
        obj.remove("mac");
    }
    Ok(serde_json::to_vec(&canonicalize(&body))?)
}

// Python HelperClient and HelperServer load the key with bytes.strip().
// Use the same ASCII byte set at BOTH ends; keys generated from random bytes
// can begin with whitespace, and trimming only the tail causes a rare HMAC
// disagreement even when the unprivileged IPC socket is accessible.
#[cfg(any(unix, test, all(windows, feature = "windows-helper-ipc-experimental")))]
fn python_bytes_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

#[cfg(any(unix, test, all(windows, feature = "windows-helper-ipc-experimental")))]
pub(crate) fn normalized_helper_secret(raw: &[u8]) -> &[u8] {
    let start = raw
        .iter()
        .position(|byte| !python_bytes_space(*byte))
        .unwrap_or(raw.len());
    let end = raw
        .iter()
        .rposition(|byte| !python_bytes_space(*byte))
        .map_or(start, |index| index + 1);
    &raw[start..end]
}

#[cfg(all(windows, feature = "windows-helper-ipc-experimental"))]
pub(crate) fn validate_windows_pipe(path: &std::path::Path) -> Result<()> {
    const PREFIX: &str = r"\\.\pipe\";
    const RELEASE_PIPE: &str = r"\\.\pipe\CommandCorePrivilegedHelperV1";
    let name = path
        .to_str()
        .and_then(|s| s.strip_prefix(PREFIX))
        .context("local Windows named pipe path required")?;
    // Deny remote paths, nested pipe names, traversal and separator tricks.
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(anyhow!("invalid Windows helper pipe name"));
    }
    // Keep alternative ephemeral pipe names in the isolated Rust test binary.
    // A future release must pin this name and independently verify the service.
    #[cfg(not(test))]
    if path != std::path::Path::new(RELEASE_PIPE) {
        return Err(anyhow!("unrecognized Windows helper pipe endpoint"));
    }
    #[cfg(test)]
    let _ = RELEASE_PIPE;
    Ok(())
}

impl HelperClient {
    #[cfg(any(unix, all(windows, feature = "windows-helper-ipc-experimental")))]
    fn signed(&self, mut payload: Value) -> Result<Value> {
        let secret_bytes = fs::read(&self.secret_path)
            .with_context(|| format!("read helper secret {}", self.secret_path.display()))?;
        let secret = normalized_helper_secret(&secret_bytes);
        if secret.len() < 32 {
            return Err(anyhow!("helper secret must contain at least 32 bytes"));
        }
        let obj = payload
            .as_object_mut()
            .context("helper payload must be object")?;
        obj.entry("request_id")
            .or_insert_with(|| Value::String(uuid::Uuid::new_v4().to_string()));
        obj.entry("timestamp").or_insert_with(|| {
            Value::from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            )
        });
        obj.entry("nonce").or_insert_with(|| {
            let nonce: String = rand::thread_rng()
                .sample_iter(&Alphanumeric)
                .take(32)
                .map(char::from)
                .collect();
            Value::String(nonce)
        });
        let bytes = canonical_bytes(&payload)?;
        let mut mac = Hmac::<Sha256>::new_from_slice(secret)
            .map_err(|_| anyhow!("invalid helper HMAC key"))?;
        mac.update(&bytes);
        payload.as_object_mut().unwrap().insert(
            "mac".into(),
            Value::String(hex::encode(mac.finalize().into_bytes())),
        );
        Ok(payload)
    }

    #[cfg(unix)]
    async fn request(&self, payload: Value, output: Option<&OutputSink>) -> Result<Value> {
        use tokio::{
            io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
            net::UnixStream,
            time::{timeout, Duration},
        };
        let stream = timeout(
            Duration::from_secs(5),
            UnixStream::connect(&self.socket_path),
        )
        .await??;
        let (read_half, mut write_half) = stream.into_split();
        let signed = self.signed(payload)?;
        let mut encoded = serde_json::to_vec(&signed)?;
        encoded.push(b'\n');
        write_half.write_all(&encoded).await?;
        write_half.flush().await?;
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        loop {
            line.clear();
            let n = timeout(Duration::from_secs(3605), reader.read_line(&mut line)).await??;
            if n == 0 {
                return Err(anyhow!("privileged helper closed without final result"));
            }
            if line.len() > 32 * 1024 * 1024 {
                return Err(anyhow!("helper response exceeded max frame"));
            }
            let msg: Value = serde_json::from_str(&line)?;
            match msg.get("type").and_then(Value::as_str).unwrap_or("") {
                "output" => {
                    if let Some(sink) = output {
                        sink.send(
                            msg.get("stream")
                                .and_then(Value::as_str)
                                .unwrap_or("stdout"),
                            msg.get("data").and_then(Value::as_str).unwrap_or(""),
                        )
                        .await;
                    }
                }
                "result" => {
                    return Ok(msg.get("outcome").cloned().unwrap_or_else(
                        || json!({"status":"error","error":"invalid_helper_result"}),
                    ))
                }
                "probe" => return Ok(msg),
                "error" => {
                    return Ok(
                        json!({"status":"error","error":msg.get("error").and_then(Value::as_str).unwrap_or("helper_error")}),
                    )
                }
                _ => {}
            }
        }
    }

    // Experimental transport only. The released Windows Agent remains fail-closed
    // because the feature is disabled in the default signed build. A hardened,
    // elevated Windows helper service, named-pipe DACL, secret ACL and owner-job
    // authentication must be separately implemented and accepted before enablement.
    #[cfg(all(windows, feature = "windows-helper-ipc-experimental"))]
    async fn request(&self, payload: Value, output: Option<&OutputSink>) -> Result<Value> {
        use tokio::{
            io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
            time::{timeout, Duration},
        };
        validate_windows_pipe(&self.socket_path)?;
        let stream = crate::windows_helper_pipe::connect_probe_pipe(&self.socket_path)
            .context("connect to local Windows helper pipe")?;
        let signed = self.signed(payload)?;
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut encoded = serde_json::to_vec(&signed)?;
        encoded.push(b'\n');
        write_half.write_all(&encoded).await?;
        write_half.flush().await?;
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        loop {
            line.clear();
            let count = timeout(Duration::from_secs(3605), reader.read_line(&mut line)).await??;
            if count == 0 {
                return Err(anyhow!("Windows helper pipe closed without a final result"));
            }
            if line.len() > 32 * 1024 * 1024 {
                return Err(anyhow!("Windows helper response exceeded max frame"));
            }
            let msg: Value = serde_json::from_str(&line)?;
            match msg.get("type").and_then(Value::as_str).unwrap_or("") {
                "output" => {
                    if let Some(sink) = output {
                        sink.send(
                            msg.get("stream")
                                .and_then(Value::as_str)
                                .unwrap_or("stdout"),
                            msg.get("data").and_then(Value::as_str).unwrap_or(""),
                        )
                        .await;
                    }
                }
                "result" => {
                    return Ok(msg.get("outcome").cloned().unwrap_or_else(
                        || json!({"status":"error","error":"invalid_helper_result"}),
                    ))
                }
                "probe" => return Ok(msg),
                "error" => {
                    return Ok(json!({"status":"error","error":
                        msg.get("error").and_then(Value::as_str).unwrap_or("helper_error")}))
                }
                _ => {}
            }
        }
    }

    #[cfg(not(any(unix, all(windows, feature = "windows-helper-ipc-experimental"))))]
    async fn request(&self, _payload: Value, _output: Option<&OutputSink>) -> Result<Value> {
        Err(anyhow!(
            "privileged helper IPC is not implemented on this platform"
        ))
    }

    pub async fn probe(&self) -> Value {
        self.request(json!({"action":"probe"}), None)
            .await
            .unwrap_or_else(|_| json!({"available":false,"max_permission_profile":"STANDARD"}))
    }

    pub async fn execute(
        &self,
        execution_id: &str,
        tool: &str,
        arguments: Value,
        output: &OutputSink,
    ) -> Result<Value> {
        self.execute_with_owner_job(execution_id, tool, arguments, output, None)
            .await
    }

    pub async fn execute_with_owner_job(
        &self,
        execution_id: &str,
        tool: &str,
        arguments: Value,
        output: &OutputSink,
        owner_job: Option<Value>,
    ) -> Result<Value> {
        #[cfg(windows)]
        {
            let _ = (execution_id, tool, arguments, output, owner_job);
            return Err(anyhow!(
                "Windows privileged helper operations require an accepted elevated service"
            ));
        }
        #[cfg(not(windows))]
        {
            let mut payload = json!({
                "action":"execute",
                "execution_id":execution_id,
                "permission_profile":"FULL_CONTROL",
                "tool":tool,
                "arguments":arguments,
            });
            if let Some(envelope) = owner_job {
                payload["owner_job"] = envelope;
            }
            self.request(payload, Some(output)).await
        }
    }

    pub async fn cancel(&self, execution_id: &str) -> Result<Value> {
        self.request(json!({"action":"cancel","execution_id":execution_id}), None)
            .await
    }
}

pub async fn runtime_capabilities(version: &str) -> Value {
    let policy = load_local_policy();
    let helper = HelperClient::default();
    let probe = if policy.configured_max == PermissionProfile::FullControl {
        helper.probe().await
    } else {
        json!({"available":false})
    };
    // No independently accepted Windows elevated helper service exists yet.
    // A local test pipe cannot promote the network Agent's permission ceiling.
    let helper_ok = !cfg!(windows)
        && policy.configured_max == PermissionProfile::FullControl
        && probe
            .get("available")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        && probe.get("max_permission_profile").and_then(Value::as_str) == Some("FULL_CONTROL");
    let effective = match policy.configured_max {
        PermissionProfile::ReadOnly => PermissionProfile::ReadOnly,
        PermissionProfile::FullControl if helper_ok => PermissionProfile::FullControl,
        _ => PermissionProfile::Standard,
    };
    let rollout_path = env::var("COMMANDCORE_AGENT_ROLLOUT_STATE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/opt/commandcore-agent/rollout.json"));
    let rollout: Value = fs::read(&rollout_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
    let command_exists = |name: &str| -> bool {
        env::var_os("PATH")
            .map(|paths| env::split_paths(&paths).any(|p| p.join(name).is_file()))
            .unwrap_or(false)
    };
    let update_trust =
        !policy.update_public_key_b64.is_empty() && !policy.update_manifest_origins.is_empty();
    let mut capabilities = json!({
        "agent_implementation":"rust",
        "filesystem":true,"shell":true,"process":true,"system":true,"transfer":true,
        "git":command_exists("git"),"docker":helper_ok && command_exists("docker"),
        "services":helper_ok,"packages":helper_ok,"system_power":helper_ok,
        "browser":false,"desktop":false,"screen":false,"keyboard":false,"mouse":false,"clipboard":false,
        "privileged_helper":helper_ok,
        "owner_job_authorization_required":probe.get("owner_job_authorization_required").and_then(Value::as_bool).unwrap_or(false),
        "agent_update":true,"agent_update_version":"1",
        "configured_max_permission_profile":policy.configured_max.as_str(),
        "policy_error":policy.policy_error,
        "local_max_permission_profile":effective.as_str(),
        "privileged_helper_version":probe.get("helper_version").cloned().unwrap_or(Value::Null),
        "filesystem_version":"1","shell_version":"1","process_version":"1","system_version":"1","transfer_version":"1",
        "git_version":"1","docker_version":"1","services_version":"1","packages_version":"1","system_power_version":"1",
        "update_rollout_status":rollout.get("status").cloned().unwrap_or(Value::Null),
        "update_candidate_version":rollout.get("candidate_version").cloned().unwrap_or(Value::Null),
        "agent_update_trust_configured":update_trust,
        "native_agent_version":version,
    });
    capabilities["structured_process_filters"] = json!(cfg!(target_os = "linux"));
    capabilities["search_exclusions"] = json!(true);
    capabilities["host_health"] = json!(cfg!(target_os = "linux"));
    capabilities["persistent_output_metadata"] = json!(cfg!(target_os = "linux"));
    #[cfg(target_os = "linux")]
    {
        capabilities["agent_process_id"] = json!(std::process::id());
        capabilities["agent_process_start"] = json!(crate::jobs::identity(std::process::id()).ok());
        capabilities["agent_boot_id"] =
            json!(fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .ok()
                .map(|s| s.trim().to_string()));
    }
    capabilities
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    #[test]
    fn helper_secret_normalization_matches_python_bytes_strip() {
        let key = b"0123456789abcdef0123456789abcdef";
        let mut raw = vec![b' ', b'\t', 0x0b];
        raw.extend_from_slice(key);
        raw.extend_from_slice(b"\r\n\x0c");
        assert_eq!(normalized_helper_secret(&raw), key);
        assert_eq!(
            normalized_helper_secret(b"\x00 middle whitespace \x00"),
            b"\x00 middle whitespace \x00"
        );
        assert!(normalized_helper_secret(b" \t\n\x0b\x0c\r ").is_empty());
    }

    #[test]
    fn helper_hmac_vector_matches_python_reference() {
        let v: Value = serde_json::from_str(include_str!(
            "../../../packages/protocol/helper-ipc-v1-vector.json"
        ))
        .unwrap();
        let secret = B64.decode(v["secret_b64"].as_str().unwrap()).unwrap();
        let payload = v["payload"].clone();
        let canonical = canonical_bytes(&payload).unwrap();
        assert_eq!(
            String::from_utf8(canonical.clone()).unwrap(),
            v["canonical_utf8"].as_str().unwrap()
        );
        let mut mac = Hmac::<Sha256>::new_from_slice(&secret).unwrap();
        mac.update(&canonical);
        assert_eq!(
            hex::encode(mac.finalize().into_bytes()),
            v["hmac_sha256_hex"].as_str().unwrap()
        );
    }

    #[cfg(all(windows, feature = "windows-helper-ipc-experimental"))]
    #[test]
    fn windows_named_pipe_endpoint_rejects_remote_and_nested_names() {
        for path in [
            r"\\remote\pipe\CommandCorePrivilegedHelperV1",
            r"\\.\pipe\..\CommandCorePrivilegedHelperV1",
            r"\\.\pipe\CommandCore\subpipe",
            r"\\.\pipe\",
            r"\\.\pipe\CommandCore/path",
            r"\\.\pipe\CommandCore?name",
            r"C:\Windows\Temp\helper.sock",
        ] {
            assert!(validate_windows_pipe(std::path::Path::new(path)).is_err());
        }
        assert!(validate_windows_pipe(std::path::Path::new(
            r"\\.\pipe\CommandCorePrivilegedHelperV1"
        ))
        .is_ok());
    }

    #[cfg(all(windows, feature = "windows-helper-ipc-experimental"))]
    #[tokio::test]
    async fn windows_named_pipe_ipc_roundtrip_is_hmac_signed_but_cannot_elevate() {
        use tokio::{
            io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
            time::{timeout, Duration},
        };
        let root = tempfile::tempdir().unwrap();
        let secret = root.path().join("test-only-helper.key");
        let key = b"0123456789abcdef0123456789abcdef";
        fs::write(&secret, key).unwrap();
        let pipe = format!(
            r"\\.\pipe\CommandCoreTest_{}",
            uuid::Uuid::new_v4().simple()
        );
        validate_windows_pipe(std::path::Path::new(&pipe)).unwrap();
        let owner = crate::windows_helper_pipe::current_test_account().unwrap();
        let mut server =
            crate::windows_helper_pipe::create_probe_pipe(std::path::Path::new(&pipe), &owner)
                .unwrap();
        let job = tokio::spawn(async move {
            server.connect().await.unwrap();
            let mut line = String::new();
            {
                let mut reader = BufReader::new(&mut server);
                reader.read_line(&mut line).await.unwrap();
            }
            assert!(crate::windows_helper_pipe::peer_matches(&server, &owner).unwrap());
            let signed: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(signed["action"], "probe");
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let mut gate = crate::windows_helper_auth::WindowsProbeGate::default();
            assert_eq!(gate.authenticate_probe(line.as_bytes(), key, now), Ok(()));
            assert_eq!(
                gate.authenticate_probe(line.as_bytes(), key, now),
                Err("replayed_nonce")
            );
            assert!(signed["request_id"].as_str().unwrap().len() >= 32);
            assert!(signed["nonce"].as_str().unwrap().len() >= 32);
            assert!(signed["timestamp"].as_u64().is_some());
            let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
            mac.update(&canonical_bytes(&signed).unwrap());
            assert_eq!(
                signed["mac"].as_str().unwrap(),
                hex::encode(mac.finalize().into_bytes())
            );
            server.write_all(b"{\"type\":\"probe\",\"available\":false,\"fixture\":\"signed_windows_named_pipe\"}\n")
                .await
                .unwrap();
            server.flush().await.unwrap();
        });
        let client = HelperClient {
            socket_path: std::path::PathBuf::from(pipe),
            secret_path: secret,
        };
        let reply = timeout(
            Duration::from_secs(10),
            client.request(json!({"action":"probe"}), None),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(reply["fixture"], "signed_windows_named_pipe");
        assert_eq!(reply["available"], false);
        job.await.unwrap();
    }
}
