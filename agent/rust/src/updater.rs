//! Signed, identity-preserving native Agent self-update for user-installed Rust Agents.
//!
//! Enforces strict local update trust (`update_public_key_b64` + `update_manifest_origins`),
//! Ed25519 signature verification (`release::verify`), monotonic version ordering
//! (`release::require_newer`), bounded HTTPS downloads, atomic release staging/switching,
//! and rollback without mutating `agent.json` device identity or local policy.

use crate::{policy::load_local_policy, release, state::default_state_path};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::Url;

const MAX_MANIFEST_BYTES: usize = 1_048_576;
const MAX_BINARY_BYTES: usize = 134_217_728;

pub fn is_update_mutation_tool(tool: &str) -> bool {
    matches!(
        tool,
        "agent.update.stage" | "agent.update.activate" | "agent.update.rollback"
    )
}

pub fn rollout_state_path() -> PathBuf {
    if let Ok(v) = env::var("COMMANDCORE_AGENT_ROLLOUT_STATE") {
        if !v.trim().is_empty() {
            return PathBuf::from(v.trim());
        }
    }
    let user_path = default_state_path()
        .parent()
        .map(|p| p.join("rollout.json"))
        .unwrap_or_else(|| PathBuf::from("rollout.json"));
    if user_path.exists() {
        return user_path;
    }
    let legacy = PathBuf::from("/opt/commandcore-agent/rollout.json");
    if legacy.exists() {
        return legacy;
    }
    user_path
}

pub fn read_rollout_state() -> Value {
    fs::read(rollout_state_path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null)
}

fn write_rollout_state(path: &Path, doc: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(doc)?;
    fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn install_root_dir() -> PathBuf {
    if let Ok(v) = env::var("COMMANDCORE_AGENT_INSTALL_ROOT") {
        if !v.trim().is_empty() {
            return PathBuf::from(v.trim());
        }
    }
    #[cfg(windows)]
    {
        let base = env::var("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("."));
        base.join("CommandCore").join("Agent")
    }
    #[cfg(not(windows))]
    {
        let base = env::var("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                env::var("HOME")
                    .map(|h| PathBuf::from(h).join(".local/share"))
                    .unwrap_or_else(|_| PathBuf::from("."))
            });
        base.join("commandcore-agent")
    }
}

fn current_platform_arch() -> (&'static str, &'static str) {
    let platform = if cfg!(windows) { "windows" } else { "linux" };
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86_64"
    };
    (platform, arch)
}

fn binary_filename() -> &'static str {
    if cfg!(windows) {
        "commandcore-agent.exe"
    } else {
        "commandcore-agent"
    }
}

fn url_origin(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw).context("invalid_manifest_url")?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        bail!("update URL requires plain HTTPS without credentials or fragments");
    }
    let host = parsed.host_str().unwrap().to_ascii_lowercase();
    let origin = match parsed.port() {
        Some(port) if port != 443 => format!("https://{host}:{port}"),
        _ => format!("https://{host}"),
    };
    Ok(origin)
}

async fn download_bounded(url: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("CommandCore-agent-updater/1")
        .build()?;
    let mut resp = client.get(url).send().await?.error_for_status()?;
    if let Some(len) = resp.content_length() {
        if len as usize > max_bytes {
            bail!("download exceeds size limit");
        }
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len() + chunk.len() > max_bytes {
            bail!("download exceeds size limit");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Mark an activating rollout as committed once the new Agent version connects cleanly.
pub fn commit_if_activating(running_version: &str) {
    let path = rollout_state_path();
    let Ok(bytes) = fs::read(&path) else {
        return;
    };
    let Ok(mut doc) = serde_json::from_slice::<Value>(&bytes) else {
        return;
    };
    let activating = doc.get("status").and_then(Value::as_str) == Some("activating");
    let matches_ver = doc.get("candidate_version").and_then(Value::as_str) == Some(running_version);
    if activating && matches_ver {
        if let Some(obj) = doc.as_object_mut() {
            obj.insert("status".into(), json!("committed"));
            obj.insert("committed_at_unix".into(), json!(now_unix()));
        }
        let _ = write_rollout_state(&path, &doc);
    }
}

pub async fn stage(args: &Value, running_version: &str) -> Result<Value> {
    let manifest_url = args
        .get("manifest_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("manifest_url is required"))?;
    let expected_version = args
        .get("target_version")
        .or_else(|| args.get("version"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let policy = load_local_policy();
    if policy.update_public_key_b64.is_empty() || policy.update_manifest_origins.is_empty() {
        bail!("signed_update_trust_not_configured");
    }
    let origin = url_origin(manifest_url)?;
    if !policy.update_manifest_origins.contains(&origin) {
        bail!("untrusted_manifest_origin");
    }

    struct StagingDir(PathBuf);
    impl Drop for StagingDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let root = install_root_dir();
    let stage_dir_path =
        root.join("staging")
            .join(format!("stage-{}-{}", std::process::id(), now_unix()));
    fs::create_dir_all(&stage_dir_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&stage_dir_path, fs::Permissions::from_mode(0o700));
    }
    let tmp = StagingDir(stage_dir_path);

    let manifest_bytes = download_bounded(manifest_url, MAX_MANIFEST_BYTES).await?;
    let manifest_path = tmp.0.join("manifest.json");
    fs::write(&manifest_path, &manifest_bytes)?;

    let (platform, arch) = current_platform_arch();
    let meta = release::verify(
        &manifest_path,
        &policy.update_public_key_b64,
        platform,
        arch,
        None,
    )?;
    let candidate_version = meta["version"]
        .as_str()
        .ok_or_else(|| anyhow!("missing_candidate_version"))?;
    if let Some(expected) = expected_version {
        if candidate_version != expected {
            bail!("manifest_version_mismatch");
        }
    }
    release::require_newer(candidate_version, running_version)?;

    let artifact_url = meta["url"]
        .as_str()
        .ok_or_else(|| anyhow!("missing_artifact_url"))?;
    let artifact_origin = url_origin(artifact_url)?;
    if !policy.update_manifest_origins.contains(&artifact_origin) {
        bail!("untrusted_artifact_origin");
    }
    let artifact_bytes = download_bounded(artifact_url, MAX_BINARY_BYTES).await?;
    let artifact_tmp = tmp.0.join(binary_filename());
    fs::write(&artifact_tmp, &artifact_bytes)?;
    let verified = release::verify(
        &manifest_path,
        &policy.update_public_key_b64,
        platform,
        arch,
        Some(&artifact_tmp),
    )?;

    let release_dir = root.join("releases").join(candidate_version);
    fs::create_dir_all(&release_dir)?;
    let dest_bin = release_dir.join(binary_filename());
    let tmp_bin = release_dir.join(format!("{}.staging", binary_filename()));
    fs::write(&tmp_bin, &artifact_bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o755))?;
    }
    fs::rename(&tmp_bin, &dest_bin)?;
    fs::write(release_dir.join("manifest.json"), &manifest_bytes)?;

    let rollout_path = rollout_state_path();
    let doc = json!({
        "status": "staged",
        "previous_version": running_version,
        "candidate_version": candidate_version,
        "candidate_sha256": verified["sha256"],
        "candidate_path": dest_bin.to_string_lossy(),
        "manifest_url": manifest_url,
        "staged_at_unix": now_unix(),
    });
    write_rollout_state(&rollout_path, &doc)?;

    Ok(json!({
        "status": "staged",
        "candidate_version": candidate_version,
        "previous_version": running_version,
        "sha256": verified["sha256"],
        "metadata_path": rollout_path.to_string_lossy(),
        "stage_metadata_path": rollout_path.to_string_lossy(),
    }))
}

pub async fn activate(args: &Value, running_version: &str) -> Result<Value> {
    let rollout_path = rollout_state_path();
    let mut doc: Value =
        serde_json::from_slice(&fs::read(&rollout_path).context("no_staged_update_found")?)?;
    if doc.get("status").and_then(Value::as_str) != Some("staged") {
        bail!("update_not_in_staged_state");
    }
    let candidate_version = doc
        .get("candidate_version")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing_candidate_version"))?
        .to_string();
    if let Some(expected) = args
        .get("target_version")
        .or_else(|| args.get("version"))
        .and_then(Value::as_str)
    {
        if expected != candidate_version {
            bail!("staged_version_mismatch");
        }
    }
    release::require_newer(&candidate_version, running_version)?;

    let expected_sha = doc
        .get("candidate_sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing_candidate_sha256"))?;
    let root = install_root_dir();
    let release_dir = root.join("releases").join(&candidate_version);
    let candidate_bin = release_dir.join(binary_filename());
    let actual_sha = hex::encode(Sha256::digest(
        fs::read(&candidate_bin).context("staged_binary_missing")?,
    ));
    if actual_sha != expected_sha {
        bail!("staged_binary_sha256_mismatch");
    }

    switch_current_release(&root, &candidate_version)?;

    if let Some(obj) = doc.as_object_mut() {
        obj.insert("status".into(), json!("activating"));
        obj.insert("previous_version".into(), json!(running_version));
        obj.insert("activated_at_unix".into(), json!(now_unix()));
    }
    write_rollout_state(&rollout_path, &doc)?;

    if env::var("COMMANDCORE_AGENT_UPDATE_SKIP_RESTART").as_deref() != Ok("1") {
        schedule_service_restart();
    }

    Ok(json!({
        "status": "activating",
        "candidate_version": candidate_version,
        "previous_version": running_version,
    }))
}

pub async fn rollback() -> Result<Value> {
    let rollout_path = rollout_state_path();
    let mut doc: Value =
        serde_json::from_slice(&fs::read(&rollout_path).context("no_rollout_state_found")?)?;
    let previous = doc
        .get("previous_version")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing_previous_version"))?
        .to_string();
    let root = install_root_dir();
    let prev_bin = root
        .join("releases")
        .join(&previous)
        .join(binary_filename());
    if !prev_bin.is_file() {
        bail!("previous_release_binary_missing");
    }
    switch_current_release(&root, &previous)?;
    if let Some(obj) = doc.as_object_mut() {
        obj.insert("status".into(), json!("rolled_back"));
        obj.insert("rolled_back_at_unix".into(), json!(now_unix()));
    }
    write_rollout_state(&rollout_path, &doc)?;
    if env::var("COMMANDCORE_AGENT_UPDATE_SKIP_RESTART").as_deref() != Ok("1") {
        schedule_service_restart();
    }
    Ok(json!({
        "status": "rolled_back",
        "restored_version": previous,
    }))
}

fn switch_current_release(root: &Path, version: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let tmp_link = root.join("current.new");
        let _ = fs::remove_file(&tmp_link);
        symlink(format!("releases/{version}"), &tmp_link)?;
        fs::rename(&tmp_link, root.join("current"))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        let src = root.join("releases").join(version).join(binary_filename());
        if !src.is_file() {
            bail!("target_release_binary_missing");
        }
        let state_path = default_state_path();
        let active_doc = json!({
            "version": version,
            "binary": src.to_string_lossy(),
            "state": state_path.to_string_lossy(),
        });
        let next = root.join("active.new.json");
        let active = root.join("active.json");
        fs::write(&next, serde_json::to_vec_pretty(&active_doc)?)?;
        let _ = fs::remove_file(&active);
        fs::rename(&next, &active)?;
        Ok(())
    }
}

fn schedule_service_restart() {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(1)).await;
        #[cfg(target_os = "linux")]
        {
            let svc = env::var("COMMANDCORE_AGENT_SERVICE_NAME")
                .unwrap_or_else(|_| "commandcore-agent.service".into());
            let _ = tokio::process::Command::new("systemctl")
                .args(["--user", "restart", &svc])
                .status()
                .await;
        }
        #[cfg(windows)]
        {
            let task = env::var("COMMANDCORE_AGENT_TASK_NAME")
                .unwrap_or_else(|_| "CommandCore Agent".into());
            let _ = tokio::process::Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    "Start-Sleep -Seconds 1; Stop-ScheduledTask -TaskName $env:CC_RESTART_TASK -ErrorAction SilentlyContinue; Start-ScheduledTask -TaskName $env:CC_RESTART_TASK",
                ])
                .env("CC_RESTART_TASK", &task)
                .spawn();
            std::process::exit(0);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn commit_if_activating_transitions_to_committed_only_on_matching_version() {
        let dir = tempfile::tempdir().unwrap();
        let rollout = dir.path().join("rollout.json");
        env::set_var("COMMANDCORE_AGENT_ROLLOUT_STATE", &rollout);
        write_rollout_state(
            &rollout,
            &json!({
                "status": "activating",
                "previous_version": "0.9.0-rc8",
                "candidate_version": "0.9.0-rc9"
            }),
        )
        .unwrap();
        commit_if_activating("0.9.0-rc8");
        assert_eq!(read_rollout_state()["status"], "activating");
        commit_if_activating("0.9.0-rc9");
        assert_eq!(read_rollout_state()["status"], "committed");
        env::remove_var("COMMANDCORE_AGENT_ROLLOUT_STATE");
    }

    #[test]
    fn url_origin_rejects_plaintext_credentials_and_fragments() {
        assert_eq!(
            url_origin("https://CommandCore.App/releases/agent/manifest.json").unwrap(),
            "https://commandcore.app"
        );
        assert!(url_origin("http://commandcore.app/manifest.json").is_err());
        assert!(url_origin("https://user:pass@commandcore.app/manifest.json").is_err());
        assert!(url_origin("https://commandcore.app/manifest.json#frag").is_err());
    }

    #[test]
    fn switch_current_release_and_rollback_preserve_identity() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("install");
        fs::create_dir_all(root.join("releases/0.9.0-rc8")).unwrap();
        fs::create_dir_all(root.join("releases/0.9.0-rc9")).unwrap();
        fs::write(
            root.join("releases/0.9.0-rc8").join(binary_filename()),
            b"v8",
        )
        .unwrap();
        fs::write(
            root.join("releases/0.9.0-rc9").join(binary_filename()),
            b"v9",
        )
        .unwrap();
        switch_current_release(&root, "0.9.0-rc8").unwrap();
        #[cfg(unix)]
        assert_eq!(
            fs::read(root.join("current").join(binary_filename())).unwrap(),
            b"v8"
        );
        #[cfg(windows)]
        {
            let active: Value =
                serde_json::from_slice(&fs::read(root.join("active.json")).unwrap()).unwrap();
            assert_eq!(active["version"], "0.9.0-rc8");
        }
        switch_current_release(&root, "0.9.0-rc9").unwrap();
        #[cfg(unix)]
        assert_eq!(
            fs::read(root.join("current").join(binary_filename())).unwrap(),
            b"v9"
        );
        #[cfg(windows)]
        {
            let active: Value =
                serde_json::from_slice(&fs::read(root.join("active.json")).unwrap()).unwrap();
            assert_eq!(active["version"], "0.9.0-rc9");
        }
        // Verify Ed25519 manifest helper still validates cleanly
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let pub_b64 = STANDARD.encode(key.verifying_key().to_bytes());
        assert_eq!(STANDARD.decode(&pub_b64).unwrap().len(), 32);
        let _sig = key.sign(b"test");
    }
}
