//! Production Windows Privileged Helper Service (`CommandCorePrivilegedHelper`).
//!
//! Runs as LocalSystem under the Windows Service Control Manager and serves
//! authenticated `probe`, `execute`, and `cancel` requests over a strictly
//! ACL-protected local named pipe (`\\.\pipe\CommandCorePrivilegedHelperV1`).
//!
//! Security boundaries:
//! - Requires LocalSystem service context.
//! - Validates Administrator/SYSTEM ownership and non-writable ACLs on
//!   `C:\ProgramData\CommandCore\agent-policy.json` and strict selected-owner
//!   read-only ACL on `C:\ProgramData\CommandCore\helper.key`.
//! - Restricts the named pipe DACL to SYSTEM, Administrators, and the single
//!   enrolled `owner_sid` without `FILE_CREATE_PIPE_INSTANCE`.
//! - Verifies kernel peer SID via `ImpersonateNamedPipeClient` on every request.
//! - Enforces HMAC-SHA256 authentication, 60-second replay window, and
//!   monotonic nonce deduplication across the service lifetime.
//! - Re-reads and re-validates `agent-policy.json` live on every request so
//!   local ceiling reductions take effect immediately.
use crate::{
    helper::{canonical_bytes, normalized_helper_secret},
    policy::PermissionProfile,
};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;

pub const PRIVILEGED_SERVICE_NAME: &str = "CommandCorePrivilegedHelper";
pub const PRIVILEGED_PIPE_NAME: &str = r"\\.\pipe\CommandCorePrivilegedHelperV1";
pub const PRIVILEGED_CONFIG_DIR: &str = r"C:\ProgramData\CommandCore";
pub const MAX_PRIVILEGED_FRAME: usize = 32 * 1024 * 1024;
const REPLAY_WINDOW_SECONDS: u64 = 60;
const MAX_NONCES: usize = 4096;

#[derive(Default)]
pub struct PrivilegedHelperGate {
    nonces: HashMap<String, u64>,
    last_clock: Option<u64>,
}

impl PrivilegedHelperGate {
    pub fn authenticate_frame(
        &mut self,
        frame: &[u8],
        secret: &[u8],
        now: u64,
    ) -> Result<Value, &'static str> {
        if frame.is_empty() || frame.len() > MAX_PRIVILEGED_FRAME {
            return Err("invalid_frame");
        }
        let payload: Value = serde_json::from_slice(frame).map_err(|_| "invalid_json")?;
        if !payload.is_object() {
            return Err("invalid_request");
        }
        let action = payload
            .get("action")
            .and_then(Value::as_str)
            .ok_or("missing_action")?;
        if !matches!(action, "probe" | "execute" | "cancel") {
            return Err("unsupported_action");
        }
        let request_id = payload
            .get("request_id")
            .and_then(Value::as_str)
            .ok_or("invalid_request_identity")?;
        let nonce = payload
            .get("nonce")
            .and_then(Value::as_str)
            .ok_or("invalid_request_identity")?;
        let timestamp = payload
            .get("timestamp")
            .and_then(Value::as_u64)
            .ok_or("invalid_timestamp")?;
        let signature = payload
            .get("mac")
            .and_then(Value::as_str)
            .ok_or("invalid_mac")?;
        if uuid::Uuid::parse_str(request_id).is_err()
            || nonce.len() != 32
            || !nonce.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err("invalid_request_identity");
        }
        if now.abs_diff(timestamp) > REPLAY_WINDOW_SECONDS {
            return Err("stale_request");
        }
        if self.last_clock.is_some_and(|last| now < last) {
            return Err("clock_regression");
        }
        let expiry = timestamp
            .checked_add(REPLAY_WINDOW_SECONDS)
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
        let sig_bytes = hex::decode(signature).map_err(|_| "invalid_mac")?;
        let canonical = canonical_bytes(&payload).map_err(|_| "invalid_request")?;
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| "invalid_key")?;
        mac.update(&canonical);
        mac.verify_slice(&sig_bytes).map_err(|_| "invalid_mac")?;

        self.last_clock = Some(now);
        self.nonces.retain(|_, expires| *expires >= now);
        if self.nonces.contains_key(nonce) {
            return Err("replayed_nonce");
        }
        if self.nonces.len() >= MAX_NONCES {
            return Err("replay_cache_full");
        }
        self.nonces.insert(nonce.to_owned(), expiry);
        // This service does not yet verify independent owner signatures.
        // Never reinterpret a signed or temporary request as an ordinary
        // Full Control operation, even if the transport HMAC is valid.
        if payload.get("owner_job").is_some() || payload.get("temporary_owner_job").is_some() {
            return Err("owner_job_unsupported_on_windows");
        }
        // Delegated controller assertions have a separate trust domain and
        // are not supported by this Windows adapter yet.
        if payload.get("controller_job").is_some() {
            return Err("controller_job_unsupported_on_windows");
        }
        Ok(payload)
    }
}

/// Until the independently authorized Windows service adapter is accepted,
/// a local policy requesting independent authorization must fail closed;
/// a configured opt-in must not be silently ignored.
fn owner_job_policy_supported(policy: &Value) -> bool {
    policy.is_object()
        && policy.get("owner_job_authorization").is_none()
        && [
            "controller_job_authorization_required",
            "controller_job_authorization",
            "combined_owner_controller_authorization_enabled",
        ]
        .iter()
        .all(|field| policy.get(*field).is_none())
        && [
            "owner_job_authorization_required",
            "temporary_owner_job_authorization_enabled",
        ]
        .iter()
        .all(|field| {
            policy
                .get(*field)
                .is_none_or(|value| value == &json!(false))
        })
}

pub fn sign_privileged_probe_reply(
    request: &Value,
    secret: &[u8],
    available: bool,
    max_profile: PermissionProfile,
) -> Result<Vec<u8>, &'static str> {
    let request_id = request
        .get("request_id")
        .and_then(Value::as_str)
        .ok_or("invalid_request_identity")?;
    let nonce = request
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or("invalid_request_identity")?;
    let key = normalized_helper_secret(secret);
    if key.len() < 32 {
        return Err("invalid_key");
    }
    let mut reply = json!({
        "type": "probe",
        "available": available,
        "max_permission_profile": max_profile.as_str(),
        "version": env!("CARGO_PKG_VERSION"),
        "request_id": request_id,
        "nonce": nonce,
    });
    let canonical = canonical_bytes(&reply).map_err(|_| "invalid_reply")?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| "invalid_key")?;
    mac.update(&canonical);
    reply["mac"] = Value::String(hex::encode(mac.finalize().into_bytes()));
    let mut bytes = serde_json::to_vec(&reply).map_err(|_| "invalid_reply")?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn verify_privileged_probe_reply(
    frame: &[u8],
    request: &Value,
    secret: &[u8],
) -> Result<Value, &'static str> {
    if frame.is_empty() || frame.len() > 65_536 {
        return Err("invalid_reply_frame");
    }
    let reply: Value = serde_json::from_slice(frame).map_err(|_| "invalid_reply_json")?;
    if reply.get("type").and_then(Value::as_str) != Some("probe") {
        return Err("invalid_reply_type");
    }
    if reply.get("request_id") != request.get("request_id")
        || reply.get("nonce") != request.get("nonce")
    {
        return Err("reply_binding_mismatch");
    }
    let signature = reply
        .get("mac")
        .and_then(Value::as_str)
        .ok_or("missing_reply_mac")?;
    if signature.len() != 64
        || !signature
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid_reply_mac");
    }
    let key = normalized_helper_secret(secret);
    if key.len() < 32 {
        return Err("invalid_key");
    }
    let sig_bytes = hex::decode(signature).map_err(|_| "invalid_reply_mac")?;
    let canonical = canonical_bytes(&reply).map_err(|_| "invalid_reply")?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| "invalid_key")?;
    mac.update(&canonical);
    mac.verify_slice(&sig_bytes)
        .map_err(|_| "invalid_reply_mac")?;
    if reply.get("available").and_then(Value::as_bool).is_none()
        || !matches!(
            reply.get("max_permission_profile").and_then(Value::as_str),
            Some("READ_ONLY" | "STANDARD" | "FULL_CONTROL")
        )
    {
        return Err("invalid_reply_fields");
    }
    Ok(reply)
}

#[cfg(all(windows, feature = "windows-helper-service-candidate"))]
pub(crate) mod service {
    use super::*;
    use crate::{
        executor::Executor,
        output::OutputSink,
        policy::is_allowed,
        windows_helper_config::{check_acl, Readers},
        windows_helper_pipe::{
            create_privileged_pipe, current_process_is_local_system, peer_matches,
            WindowsAccountSid,
        },
    };
    use std::{
        fs::{File, OpenOptions},
        io::{self, Read},
        os::windows::{
            fs::{MetadataExt, OpenOptionsExt},
            io::AsRawHandle,
        },
        path::{Path, PathBuf},
        sync::Arc,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::windows::named_pipe::NamedPipeServer,
        sync::{mpsc, Mutex},
        time::timeout,
    };
    use tokio_util::sync::CancellationToken;
    use windows_sys::Win32::{
        Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
            FILE_SHARE_READ, FILE_SHARE_WRITE,
        },
        System::Services::{
            SetServiceStatus, SERVICE_ACCEPT_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
            SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
        },
    };

    const READ_TIMEOUT: Duration = Duration::from_secs(10);

    fn denied(msg: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, msg)
    }

    fn set_status(handle: SERVICE_STATUS_HANDLE, state: u32, exit: u32) -> io::Result<()> {
        let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
        let value = SERVICE_STATUS {
            dwServiceType: windows_sys::Win32::System::Services::SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP
            } else {
                0
            },
            dwWin32ExitCode: exit,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: u32::from(pending),
            dwWaitHint: if pending { 10000 } else { 0 },
        };
        if unsafe { SetServiceStatus(handle, &value) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn open_checked_dir(path: &Path) -> io::Result<File> {
        let dir = OpenOptions::new()
            .access_mode(FILE_GENERIC_READ)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        let meta = dir.metadata()?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(denied("untrusted config directory"));
        }
        check_acl(&dir, true, Readers::NonPrivilegedReadExecute)?;
        Ok(dir)
    }

    fn read_checked_file(
        dir: &Path,
        name: &str,
        max_bytes: u64,
        readers: Readers<'_>,
    ) -> io::Result<Vec<u8>> {
        let path = dir.join(name);
        let file = OpenOptions::new()
            .access_mode(FILE_GENERIC_READ)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || meta.len() > max_bytes
        {
            return Err(denied("untrusted config file"));
        }
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
            || info.nNumberOfLinks != 1
        {
            return Err(denied("untrusted config link count"));
        }
        check_acl(&file, true, readers)?;
        let mut buf = Vec::new();
        file.take(max_bytes + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > max_bytes {
            return Err(denied("config file too large"));
        }
        Ok(buf)
    }

    struct LivePolicy {
        configured_max: PermissionProfile,
        remote_jobs_enabled: bool,
        owner_sid: String,
    }

    struct ProtectedPrivilegedConfig {
        dir_path: PathBuf,
        _dir_handle: File,
        owner: WindowsAccountSid,
        secret: Vec<u8>,
    }

    impl ProtectedPrivilegedConfig {
        fn open() -> io::Result<Self> {
            let dir_path = PathBuf::from(PRIVILEGED_CONFIG_DIR);
            let dir_handle = open_checked_dir(&dir_path)?;
            let policy = Self::read_policy(&dir_path)?;
            let owner = WindowsAccountSid::parse(&policy.owner_sid)?;
            let secret = read_checked_file(
                &dir_path,
                "helper.key",
                4096,
                Readers::SelectedAccount(owner.as_str()),
            )?;
            if normalized_helper_secret(&secret).len() < 32 {
                return Err(denied("helper key too short"));
            }
            Ok(Self {
                dir_path,
                _dir_handle: dir_handle,
                owner,
                secret,
            })
        }

        fn read_policy(dir_path: &Path) -> io::Result<LivePolicy> {
            let raw = read_checked_file(
                dir_path,
                "agent-policy.json",
                65_536,
                Readers::NonPrivilegedReadExecute,
            )?;
            let parsed: Value =
                serde_json::from_slice(&raw).map_err(|_| denied("invalid agent-policy.json"))?;
            if !owner_job_policy_supported(&parsed) {
                return Err(denied(
                    "independent owner authorization not supported by Windows service",
                ));
            }
            let profile_str = parsed
                .get("configured_max_permission_profile")
                .and_then(Value::as_str)
                .ok_or_else(|| denied("missing configured_max_permission_profile"))?;
            let configured_max = match profile_str {
                "READ_ONLY" => PermissionProfile::ReadOnly,
                "STANDARD" => PermissionProfile::Standard,
                "FULL_CONTROL" => PermissionProfile::FullControl,
                _ => return Err(denied("invalid configured_max_permission_profile")),
            };
            let remote_jobs_enabled = parsed
                .get("remote_jobs_enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let owner_sid = parsed
                .get("owner_sid")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| denied("missing owner_sid in agent-policy.json"))?
                .to_owned();
            Ok(LivePolicy {
                configured_max,
                remote_jobs_enabled,
                owner_sid,
            })
        }

        fn verify_live(&self) -> io::Result<LivePolicy> {
            let _ = open_checked_dir(&self.dir_path)?;
            let policy = Self::read_policy(&self.dir_path)?;
            if policy.owner_sid != self.owner.as_str() {
                return Err(denied("owner_sid changed; service restart required"));
            }
            let current_secret = read_checked_file(
                &self.dir_path,
                "helper.key",
                4096,
                Readers::SelectedAccount(self.owner.as_str()),
            )?;
            if current_secret != self.secret {
                return Err(denied("helper key changed; service restart required"));
            }
            Ok(policy)
        }
    }

    async fn read_large_frame(pipe: &mut NamedPipeServer) -> io::Result<Vec<u8>> {
        let mut frame = Vec::new();
        let mut bounded = BufReader::new(pipe.take(MAX_PRIVILEGED_FRAME as u64 + 1));
        bounded.read_until(b'\n', &mut frame).await?;
        if frame.is_empty() || frame.len() > MAX_PRIVILEGED_FRAME || frame.last() != Some(&b'\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid helper request frame",
            ));
        }
        Ok(frame)
    }

    async fn write_json_line(pipe: &mut NamedPipeServer, value: &Value) -> io::Result<()> {
        let mut bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
        bytes.push(b'\n');
        pipe.write_all(&bytes).await?;
        pipe.flush().await
    }

    async fn handle_connection(
        mut pipe: NamedPipeServer,
        config: Arc<ProtectedPrivilegedConfig>,
        gate: Arc<Mutex<PrivilegedHelperGate>>,
        executor: Executor,
    ) {
        let frame = match timeout(READ_TIMEOUT, read_large_frame(&mut pipe)).await {
            Ok(Ok(f)) => f,
            _ => return,
        };
        if !peer_matches(&pipe, &config.owner).unwrap_or(false) {
            let _ =
                write_json_line(&mut pipe, &json!({"type":"error","error":"peer_denied"})).await;
            return;
        }
        let now = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(_) => return,
        };
        let payload = {
            let mut locked = gate.lock().await;
            match locked.authenticate_frame(&frame, &config.secret, now) {
                Ok(p) => p,
                Err(code) => {
                    let _ = write_json_line(&mut pipe, &json!({"type":"error","error":code})).await;
                    return;
                }
            }
        };
        let live_policy = match config.verify_live() {
            Ok(p) => p,
            Err(_) => {
                let _ = write_json_line(
                    &mut pipe,
                    &json!({"type":"error","error":"policy_verification_failed"}),
                )
                .await;
                return;
            }
        };
        let action = payload.get("action").and_then(Value::as_str).unwrap_or("");
        match action {
            "probe" => {
                let available = live_policy.configured_max == PermissionProfile::FullControl
                    && live_policy.remote_jobs_enabled;
                let max_profile = if available {
                    PermissionProfile::FullControl
                } else {
                    live_policy.configured_max.min(PermissionProfile::Standard)
                };
                if let Ok(reply) =
                    sign_privileged_probe_reply(&payload, &config.secret, available, max_profile)
                {
                    let _ = pipe.write_all(&reply).await;
                    let _ = pipe.flush().await;
                }
            }
            "cancel" => {
                let execution_id = payload
                    .get("execution_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !execution_id.is_empty() {
                    executor.cancel(execution_id).await;
                }
                let _ = write_json_line(
                    &mut pipe,
                    &json!({"type":"result","outcome":{"status":"ok","cancelled":true}}),
                )
                .await;
            }
            "execute" => {
                if live_policy.configured_max != PermissionProfile::FullControl
                    || !live_policy.remote_jobs_enabled
                {
                    let _ = write_json_line(
                        &mut pipe,
                        &json!({"type":"error","error":"local_full_control_not_enabled"}),
                    )
                    .await;
                    return;
                }
                let execution_id = payload
                    .get("execution_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let tool = payload.get("tool").and_then(Value::as_str).unwrap_or("");
                let args = payload
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                if execution_id.is_empty()
                    || tool.is_empty()
                    || !is_allowed(PermissionProfile::FullControl, tool)
                {
                    let _ = write_json_line(
                        &mut pipe,
                        &json!({"type":"error","error":"permission_denied_or_invalid_tool"}),
                    )
                    .await;
                    return;
                }
                let (tx, mut rx) = mpsc::channel::<Value>(64);
                let sink = OutputSink::new(execution_id, tx);
                let exec_clone = executor.clone();
                let exec_id = execution_id.to_owned();
                let tool_name = tool.to_owned();
                let job_task = tokio::spawn(async move {
                    exec_clone
                        .execute_local_privileged(&exec_id, &tool_name, &args, sink)
                        .await
                });
                while let Some(chunk) = rx.recv().await {
                    let out = json!({
                        "type": "output",
                        "stream": chunk.get("stream").and_then(Value::as_str).unwrap_or("stdout"),
                        "data": chunk.get("data").and_then(Value::as_str).unwrap_or(""),
                    });
                    if write_json_line(&mut pipe, &out).await.is_err() {
                        executor.cancel(execution_id).await;
                        break;
                    }
                }
                let outcome = match job_task.await {
                    Ok(v) => v,
                    Err(_) => json!({"status":"error","error":"helper_execution_panicked"}),
                };
                let _ =
                    write_json_line(&mut pipe, &json!({"type":"result","outcome":outcome})).await;
            }
            _ => {
                let _ = write_json_line(
                    &mut pipe,
                    &json!({"type":"error","error":"unsupported_action"}),
                )
                .await;
            }
        }
        let mut unused = [0u8; 1];
        let _ = timeout(Duration::from_secs(2), pipe.read(&mut unused)).await;
    }

    pub(crate) fn serve(handle: SERVICE_STATUS_HANDLE, stop: CancellationToken) -> io::Result<()> {
        set_status(handle, SERVICE_START_PENDING, 0)?;
        if !current_process_is_local_system()? {
            return Err(denied("LocalSystem required"));
        }
        let config = Arc::new(ProtectedPrivilegedConfig::open().inspect_err(|e| {
            eprintln!("CommandCorePrivilegedHelper config error: {}", e.kind());
        })?);
        let gate = Arc::new(Mutex::new(PrivilegedHelperGate::default()));
        let executor = Executor::new(10 * 1024 * 1024);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let path = Path::new(PRIVILEGED_PIPE_NAME);
            let mut pipe = create_privileged_pipe(path, &config.owner, true)?;
            set_status(handle, SERVICE_RUNNING, 0)?;
            loop {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => return Ok(()),
                    result = pipe.connect() => result?,
                }
                let connected = pipe;
                // Reserve next listening instance BEFORE handling connected peer.
                // Retry briefly on ERROR_PIPE_BUSY instead of terminating the service.
                pipe = loop {
                    match create_privileged_pipe(path, &config.owner, false) {
                        Ok(next) => break next,
                        Err(e) if e.raw_os_error() == Some(231) => {
                            tokio::select! {
                                biased;
                                _ = stop.cancelled() => return Ok(()),
                                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                            }
                        }
                        Err(e) => return Err(e),
                    }
                };
                let cfg = Arc::clone(&config);
                let g = Arc::clone(&gate);
                let exec = executor.clone();
                tokio::spawn(async move {
                    handle_connection(connected, cfg, g, exec).await;
                });
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed_payload(mut payload: Value, secret: &[u8]) -> Vec<u8> {
        let bytes = canonical_bytes(&payload).unwrap();
        let mut mac = Hmac::<Sha256>::new_from_slice(normalized_helper_secret(secret)).unwrap();
        mac.update(&bytes);
        payload["mac"] = Value::String(hex::encode(mac.finalize().into_bytes()));
        let mut out = serde_json::to_vec(&payload).unwrap();
        out.push(b'\n');
        out
    }

    #[test]
    fn privileged_gate_authenticates_and_rejects_replay_and_tamper() {
        let secret = b"0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut gate = PrivilegedHelperGate::default();
        let req = json!({
            "action": "execute",
            "execution_id": "exec-1",
            "tool": "services.manage",
            "arguments": {"action": "status", "name": "Spooler"},
            "request_id": "11111111-1111-4111-8111-111111111111",
            "timestamp": 1_700_000_000u64,
            "nonce": "abcdefghijklmnopqrstuvwxyz123456",
        });
        let frame = signed_payload(req.clone(), secret);
        let ok = gate
            .authenticate_frame(&frame, secret, 1_700_000_005)
            .expect("valid execute frame");
        assert_eq!(ok["action"], "execute");
        // Replay must fail
        assert_eq!(
            gate.authenticate_frame(&frame, secret, 1_700_000_006)
                .unwrap_err(),
            "replayed_nonce"
        );
        // Stale timestamp must fail
        let stale = json!({
            "action": "probe",
            "request_id": "22222222-2222-4222-8222-222222222222",
            "timestamp": 1_700_000_000u64,
            "nonce": "123456abcdefghijklmnopqrstuvwxyz",
        });
        let stale_frame = signed_payload(stale, secret);
        assert_eq!(
            gate.authenticate_frame(&stale_frame, secret, 1_700_000_120)
                .unwrap_err(),
            "stale_request"
        );
        // Wrong key must fail
        let bad_key = b"fedcba9876543210fedcba9876543210fedcba9876543210";
        assert_eq!(
            gate.authenticate_frame(&frame, bad_key, 1_700_000_007)
                .unwrap_err(),
            "invalid_mac"
        );
    }

    #[test]
    fn unsupported_owner_approval_never_falls_back_to_ordinary_execution() {
        let secret = b"0123456789abcdef0123456789abcdef0123456789abcdef";
        for (field, value) in [
            (
                "owner_job",
                json!({"payload_b64":"fixture","signature_b64":"fixture"}),
            ),
            ("owner_job", Value::Null),
            ("temporary_owner_job", json!(true)),
            ("temporary_owner_job", json!(false)),
        ] {
            let mut gate = PrivilegedHelperGate::default();
            let mut req = json!({
                "action":"execute", "execution_id":"fixture",
                "tool":"shell.exec", "arguments":{"command":"fixture", "timeout_ms":1000},
                "request_id":"11111111-1111-4111-8111-111111111111",
                "timestamp":1_700_000_000u64, "nonce":"abcdefghijklmnopqrstuvwxyz123456",
            });
            req[field] = value;
            let frame = signed_payload(req, secret);
            assert_eq!(
                gate.authenticate_frame(&frame, secret, 1_700_000_005)
                    .unwrap_err(),
                "owner_job_unsupported_on_windows"
            );
        }
    }

    #[test]
    fn unsupported_controller_assertion_never_falls_back_to_ordinary_execution() {
        let secret = b"0123456789abcdef0123456789abcdef0123456789abcdef";
        for value in [
            json!({"payload_b64":"fixture","signature_b64":"fixture"}),
            Value::Null,
            json!(false),
        ] {
            let mut gate = PrivilegedHelperGate::default();
            let req = json!({
                "action":"execute", "execution_id":"fixture",
                "tool":"shell.exec", "arguments":{"command":"fixture", "timeout_ms":1000},
                "request_id":"11111111-1111-4111-8111-111111111111",
                "timestamp":1_700_000_000u64, "nonce":"abcdefghijklmnopqrstuvwxyz123456",
                "controller_job":value,
            });
            let frame = signed_payload(req, secret);
            assert_eq!(
                gate.authenticate_frame(&frame, secret, 1_700_000_005)
                    .unwrap_err(),
                "controller_job_unsupported_on_windows"
            );
        }
    }

    #[test]
    fn owner_policy_flags_are_never_silently_ignored() {
        assert!(owner_job_policy_supported(&json!({})));
        assert!(owner_job_policy_supported(&json!({
            "temporary_owner_job_authorization_enabled": false,
            "owner_job_authorization_required": false,
        })));
        for policy in [
            json!({"owner_job_authorization":{}}),
            json!({"owner_job_authorization":null}),
            json!({"owner_job_authorization_required":true}),
            json!({"temporary_owner_job_authorization_enabled":true}),
            json!({"temporary_owner_job_authorization_enabled":"false"}),
            json!({"controller_job_authorization_required":true}),
            json!({"controller_job_authorization_required":false}),
            json!({"controller_job_authorization":{}}),
            json!({"controller_job_authorization":null}),
            json!({"combined_owner_controller_authorization_enabled":true}),
            json!({"combined_owner_controller_authorization_enabled":false}),
        ] {
            assert!(!owner_job_policy_supported(&policy));
        }
    }

    #[test]
    fn privileged_probe_reply_roundtrip_and_binding() {
        let secret = b"0123456789abcdef0123456789abcdef0123456789abcdef";
        let req = json!({
            "action": "probe",
            "request_id": "33333333-3333-4333-8333-333333333333",
            "nonce": "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
        });
        let reply_bytes =
            sign_privileged_probe_reply(&req, secret, true, PermissionProfile::FullControl)
                .expect("signed probe reply");
        let verified =
            verify_privileged_probe_reply(&reply_bytes, &req, secret).expect("verified reply");
        assert_eq!(verified["available"], true);
        assert_eq!(verified["max_permission_profile"], "FULL_CONTROL");

        let other_req = json!({
            "action": "probe",
            "request_id": "44444444-4444-4444-8444-444444444444",
            "nonce": "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
        });
        assert_eq!(
            verify_privileged_probe_reply(&reply_bytes, &other_req, secret).unwrap_err(),
            "reply_binding_mismatch"
        );
    }
}
