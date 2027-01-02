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
    {
        let candidate = cfg!(feature = "windows-helper-service-candidate")
            && path == std::path::Path::new(r"\\.\pipe\CommandCoreWindowsHelperCandidateV1");
        if path != std::path::Path::new(RELEASE_PIPE) && !candidate {
            return Err(anyhow!("unrecognized Windows helper pipe endpoint"));
        }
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

    #[cfg(all(windows, feature = "windows-helper-ipc-experimental"))]
    async fn request(&self, payload: Value, output: Option<&OutputSink>) -> Result<Value> {
        use crate::windows_privileged_helper::{
            verify_privileged_probe_reply, MAX_PRIVILEGED_FRAME,
        };
        use tokio::{
            io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
            time::{timeout, Duration},
        };
        if payload.get("action").and_then(Value::as_str) == Some("probe")
            && self.socket_path
                == std::path::Path::new(r"\\.\pipe\CommandCoreWindowsHelperCandidateV1")
        {
            return self.experimental_probe_checked().await;
        }
        validate_windows_pipe(&self.socket_path).context("windows_helper_endpoint")?;
        let secret = fs::read(&self.secret_path)
            .with_context(|| format!("read helper secret {}", self.secret_path.display()))?;
        let signed = self.signed(payload)?;
        let mut encoded = serde_json::to_vec(&signed)?;
        encoded.push(b'\n');
        let stream = crate::windows_helper_pipe::connect_probe_pipe(&self.socket_path)
            .context("windows_helper_connect")?;
        let (read_half, mut write_half) = tokio::io::split(stream);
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
            if line.len() > MAX_PRIVILEGED_FRAME {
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
                "probe" => {
                    let verified = verify_privileged_probe_reply(line.as_bytes(), &signed, &secret)
                        .or_else(|_| {
                            crate::windows_helper_auth::verify_probe_reply(
                                line.as_bytes(),
                                &signed,
                                &secret,
                            )
                        })
                        .map_err(|e| anyhow!("windows_helper_probe_verify: {e}"))?;
                    return Ok(verified);
                }
                "error" => {
                    return Ok(
                        json!({"status":"error","error":msg.get("error").and_then(Value::as_str).unwrap_or("helper_error")}),
                    )
                }
                _ => {}
            }
        }
    }

    /// Diagnostic probe only; preserves the failure instead of silently
    /// converting it into the unavailable capability response.
    #[cfg(all(windows, feature = "windows-helper-ipc-experimental"))]
    pub async fn experimental_probe_checked(&self) -> Result<Value> {
        self.experimental_probe_with_peer_check(|_| Ok(())).await
    }

    /// Experimental caller-supplied peer check on the actual connected handle.
    /// The caller must obtain its expected identity from trusted local state.
    #[cfg(all(windows, feature = "windows-helper-ipc-experimental"))]
    pub async fn experimental_probe_with_peer_check(
        &self,
        mut verify_peer: impl FnMut(
            &tokio::net::windows::named_pipe::NamedPipeClient,
        ) -> std::io::Result<()>,
    ) -> Result<Value> {
        use crate::{
            windows_helper_auth::verify_probe_reply,
            windows_helper_server::{read_frame, IO_TIMEOUT},
        };
        use tokio::{io::AsyncWriteExt, time::timeout};
        validate_windows_pipe(&self.socket_path).context("probe_endpoint")?;
        let mut stream = crate::windows_helper_pipe::connect_probe_pipe(&self.socket_path)
            .context("probe_connect")?;
        verify_peer(&stream).context("probe_peer")?;
        let secret = fs::read(&self.secret_path).context("probe_key")?;
        let signed = self
            .signed(json!({"action":"probe"}))
            .context("probe_sign")?;
        let mut encoded = serde_json::to_vec(&signed)?;
        encoded.push(b'\n');
        let frame = timeout(IO_TIMEOUT, async {
            stream.write_all(&encoded).await?;
            stream.flush().await?;
            read_frame(&mut stream).await
        })
        .await
        .context("probe_timeout")?
        .context("probe_io")?;
        verify_peer(&stream).context("probe_peer")?;
        verify_probe_reply(&frame, &signed, &secret)
            .map_err(|e| anyhow!(e))
            .context("probe_reply")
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
        self.execute_with_owner_job(execution_id, tool, arguments, output, None, false)
            .await
    }

    pub async fn execute_with_owner_job(
        &self,
        execution_id: &str,
        tool: &str,
        arguments: Value,
        output: &OutputSink,
        owner_job: Option<Value>,
        temporary_owner_job: bool,
    ) -> Result<Value> {
        self.execute_with_authorization(
            execution_id,
            tool,
            arguments,
            output,
            owner_job,
            temporary_owner_job,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_with_authorization(
        &self,
        execution_id: &str,
        tool: &str,
        arguments: Value,
        output: &OutputSink,
        owner_job: Option<Value>,
        temporary_owner_job: bool,
        controller_job: Option<Value>,
    ) -> Result<Value> {
        if controller_job
            .as_ref()
            .is_some_and(|proof| !proof.is_object())
            || (controller_job.is_some() && (owner_job.is_some() || temporary_owner_job))
        {
            return Err(anyhow!("invalid_authorization_envelope"));
        }
        #[cfg(all(windows, not(feature = "windows-helper-ipc-experimental")))]
        {
            let _ = (
                execution_id,
                tool,
                arguments,
                output,
                owner_job,
                temporary_owner_job,
                controller_job,
            );
            Err(anyhow!(
                "Windows privileged helper operations require windows-helper-ipc-experimental"
            ))
        }
        #[cfg(any(
            not(windows),
            all(windows, feature = "windows-helper-ipc-experimental")
        ))]
        {
            let mut payload = json!({
                "action":"execute",
                "execution_id":execution_id,
                "permission_profile":"FULL_CONTROL",
                "tool":tool,
                "arguments":arguments,
            });
            if let Some(envelope) = controller_job {
                payload["controller_job"] = envelope;
            }
            if let Some(envelope) = owner_job {
                payload["owner_job"] = envelope;
            }
            if temporary_owner_job {
                payload["temporary_owner_job"] = json!(true);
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
    let helper_supported =
        cfg!(unix) || cfg!(all(windows, feature = "windows-helper-ipc-experimental"));
    let helper_ok = helper_supported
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
    let rollout = crate::updater::read_rollout_state();
    let command_exists = |name: &str| -> bool {
        env::var_os("PATH")
            .map(|paths| env::split_paths(&paths).any(|p| p.join(name).is_file()))
            .unwrap_or(false)
    };
    let update_trust =
        !policy.update_public_key_b64.is_empty() && !policy.update_manifest_origins.is_empty();
    let desk = crate::desktop::desktop_capabilities();
    let mut capabilities = json!({
        "agent_implementation":"rust",
        "filesystem":true,"shell":true,"process":true,"system":true,"transfer":true,
        "git":command_exists("git"),"docker":helper_ok && command_exists("docker"),
        "services":helper_ok,"packages":helper_ok,"system_power":helper_ok,
        "browser":false,
        "desktop":desk["desktop"],
        "screen":desk["screen"],
        "keyboard":desk["keyboard"],
        "mouse":desk["mouse"],
        "clipboard":desk["clipboard"],
        "privileged_helper":helper_ok,
        "owner_job_authorization_required":probe.get("owner_job_authorization_required").and_then(Value::as_bool).unwrap_or(false),
        "temporary_owner_job_authorization_enabled":helper_ok && probe.get("temporary_owner_job_authorization_enabled").and_then(Value::as_bool).unwrap_or(false),
        "agent_update":true,"agent_update_version":"1",
        "configured_max_permission_profile":policy.configured_max.as_str(),
        "policy_error":policy.policy_error,
        "remote_jobs_enabled":policy.remote_jobs_enabled,
        "local_max_permission_profile":effective.as_str(),
        "privileged_helper_version":probe.get("helper_version").cloned().unwrap_or(Value::Null),
        "filesystem_version":"1","shell_version":"1","process_version":"1","system_version":"1","transfer_version":"1",
        "git_version":"1","docker_version":"1","services_version":"1","packages_version":"1","system_power_version":"1",
        "update_rollout_status":rollout.get("status").cloned().unwrap_or(Value::Null),
        "update_candidate_version":rollout.get("candidate_version").cloned().unwrap_or(Value::Null),
        "agent_update_trust_configured":update_trust,
        "native_agent_version":version,
    });
    capabilities["controller_job_authorization_required"] = json!(
        helper_ok
            && probe
                .get("controller_job_authorization_required")
                .and_then(Value::as_bool)
                .unwrap_or(false)
    );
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

    #[cfg(unix)]
    #[tokio::test]
    async fn controller_envelope_is_preserved_in_authenticated_helper_frame() {
        use tokio::{
            io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
            net::UnixListener,
            sync::mpsc,
            time::{timeout, Duration},
        };
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("test.sock");
        let secret = root.path().join("test-only-helper.key");
        fs::write(&secret, b"0123456789abcdef0123456789abcdef").unwrap();
        let listener = UnixListener::bind(&socket).unwrap();
        let helper = HelperClient {
            socket_path: socket,
            secret_path: secret,
        };
        let proof = json!({"payload_b64":"fixture","signature_b64":"fixture"});
        let expected = proof.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut line = String::new();
            BufReader::new(read).read_line(&mut line).await.unwrap();
            let frame: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(frame["controller_job"], expected);
            assert_eq!(frame["permission_profile"], "FULL_CONTROL");
            assert_eq!(frame["execution_id"], "fixture");
            assert_eq!(frame["arguments"], json!({"command":"fixture"}));
            assert!(frame.get("owner_job").is_none());
            assert!(frame.get("temporary_owner_job").is_none());
            assert!(frame["mac"].as_str().is_some());
            write
                .write_all(b"{\"type\":\"error\",\"error\":\"fixture_no_execution\"}\n")
                .await
                .unwrap();
        });
        let (tx, _rx) = mpsc::channel(2);
        let output = OutputSink::new("fixture", tx);
        assert!(helper
            .execute_with_authorization(
                "fixture",
                "shell.exec",
                json!({"command":"fixture"}),
                &output,
                Some(proof.clone()),
                false,
                Some(proof.clone()),
            )
            .await
            .is_err());
        let result = timeout(
            Duration::from_secs(3),
            helper.execute_with_authorization(
                "fixture",
                "shell.exec",
                json!({"command":"fixture"}),
                &output,
                None,
                false,
                Some(proof),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result["error"], "fixture_no_execution");
        timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
    }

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
        use crate::windows_helper_pipe::{
            connect_probe_pipe, create_probe_pipe, current_test_account,
        };
        use crate::windows_helper_server::{read_frame, serve_probe_pipe};
        use tokio::{
            io::AsyncWriteExt,
            time::{sleep, timeout, Duration},
        };
        use tokio_util::sync::CancellationToken;
        let root = tempfile::tempdir().unwrap();
        let secret = root.path().join("test-only-helper.key");
        let key = b"0123456789abcdef0123456789abcdef";
        fs::write(&secret, key).unwrap();
        let pipe = PathBuf::from(format!(
            r"\\.\pipe\CommandCoreTest_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let owner = current_test_account().unwrap();
        let server = create_probe_pipe(&pipe, &owner).unwrap();
        let stop = CancellationToken::new();
        let job = tokio::spawn({
            let stop = stop.clone();
            let path = pipe.clone();
            async move { serve_probe_pipe(server, &path, owner, key, stop, || Ok(())).await }
        });
        let client = HelperClient {
            socket_path: pipe.clone(),
            secret_path: secret,
        };
        let reply = client
            .request(json!({"action":"probe"}), None)
            .await
            .unwrap();
        assert_eq!(reply["available"], false);
        assert_eq!(reply["max_permission_profile"], "STANDARD");
        assert_eq!(reply["helper_version"], env!("CARGO_PKG_VERSION"));
        assert!(client
            .request(json!({"action":"execute"}), None)
            .await
            .is_err());
        let signed = client.signed(json!({"action":"probe"})).unwrap();
        let mut bytes = serde_json::to_vec(&signed).unwrap();
        bytes.push(b'\n');
        async fn connect(
            path: &std::path::Path,
        ) -> tokio::net::windows::named_pipe::NamedPipeClient {
            timeout(Duration::from_secs(3), async {
                loop {
                    match connect_probe_pipe(path) {
                        Ok(p) => return p,
                        Err(_) => sleep(Duration::from_millis(20)).await,
                    }
                }
            })
            .await
            .unwrap()
        }
        let mut first = connect(&pipe).await;
        first.write_all(&bytes).await.unwrap();
        assert!(timeout(Duration::from_secs(3), read_frame(&mut first))
            .await
            .unwrap()
            .is_ok());
        drop(first);
        let mut replay = connect(&pipe).await;
        replay.write_all(&bytes).await.unwrap();
        assert!(timeout(Duration::from_secs(3), read_frame(&mut replay))
            .await
            .unwrap()
            .is_err());
        drop(replay);
        let mut stalled = connect(&pipe).await;
        stalled.write_all(b"{").await.unwrap();
        stop.cancel();
        timeout(Duration::from_secs(3), job)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        drop(stalled);
    }
}
