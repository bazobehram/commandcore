use serde_json::Value;
use std::{
    collections::BTreeSet,
    env, fs,
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum PermissionProfile {
    ReadOnly,
    Standard,
    FullControl,
}

impl PermissionProfile {
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_uppercase().as_str() {
            "FULL_CONTROL" => Self::FullControl,
            "STANDARD" => Self::Standard,
            _ => Self::ReadOnly,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "READ_ONLY",
            Self::Standard => "STANDARD",
            Self::FullControl => "FULL_CONTROL",
        }
    }
}

#[derive(Clone, Debug)]
pub struct LocalPolicy {
    pub configured_max: PermissionProfile,
    pub update_public_key_b64: String,
    pub update_manifest_origins: BTreeSet<String>,
    pub policy_error: Option<String>,
    pub stop_managed_jobs_on_revocation: bool,
    pub remote_jobs_enabled: bool,
}

impl Default for LocalPolicy {
    fn default() -> Self {
        Self {
            configured_max: PermissionProfile::Standard,
            update_public_key_b64: String::new(),
            update_manifest_origins: BTreeSet::new(),
            policy_error: None,
            stop_managed_jobs_on_revocation: false,
            remote_jobs_enabled: true,
        }
    }
}

pub fn policy_path() -> PathBuf {
    env::var("COMMANDCORE_AGENT_POLICY")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            if cfg!(windows) {
                PathBuf::from(r"C:\ProgramData\CommandCore\agent-policy.json")
            } else {
                PathBuf::from("/etc/commandcore/agent-policy.json")
            }
        })
}

pub fn load_local_policy() -> LocalPolicy {
    load_policy_at(&policy_path())
}

pub fn load_policy_at(path: &Path) -> LocalPolicy {
    let required =
        env::var_os("COMMANDCORE_AGENT_REQUIRE_LOCAL_POLICY").is_some_and(|value| value != "0");
    load_policy_at_with_requirement(path, required)
}

fn load_policy_at_with_requirement(path: &Path, required: bool) -> LocalPolicy {
    let mut out = LocalPolicy::default();
    let loaded = read_policy(path, required);
    let v = match loaded {
        Ok(Some(v)) => v,
        Ok(None) if !required => {
            apply_update_trust_fallback(&mut out);
            return constrain_environment(out);
        }
        Ok(None) | Err(_) => {
            out.configured_max = PermissionProfile::ReadOnly;
            out.policy_error = Some("invalid_or_unreadable_or_untrusted".into());
            out.remote_jobs_enabled = false;
            apply_update_trust_fallback(&mut out);
            return constrain_environment(out);
        }
    };
    out.remote_jobs_enabled = v
        .get("remote_jobs_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    out.stop_managed_jobs_on_revocation = v
        .get("stop_managed_jobs_on_revocation")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Some(profile) = v
        .get("configured_max_permission_profile")
        .and_then(Value::as_str)
    {
        out.configured_max = match profile {
            "READ_ONLY" => PermissionProfile::ReadOnly,
            "STANDARD" => PermissionProfile::Standard,
            "FULL_CONTROL" => PermissionProfile::FullControl,
            _ => unreachable!(),
        };
    }
    out.update_public_key_b64 = v
        .get("update_public_key_b64")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if let Some(items) = v.get("update_manifest_origins").and_then(Value::as_array) {
        for item in items {
            if let Some(s) = item.as_str() {
                let clean = s.trim().trim_end_matches('/').to_ascii_lowercase();
                if !clean.is_empty() {
                    out.update_manifest_origins.insert(clean);
                }
            }
        }
    }
    apply_update_trust_fallback(&mut out);
    constrain_environment(out)
}

pub fn update_trust_path() -> PathBuf {
    if let Ok(v) = env::var("COMMANDCORE_AGENT_UPDATE_TRUST_PATH") {
        if !v.trim().is_empty() {
            return PathBuf::from(v.trim());
        }
    }
    let candidate = crate::state::default_state_path()
        .parent()
        .map(|p| p.join("update-trust.json"))
        .unwrap_or_else(|| PathBuf::from("update-trust.json"));
    #[cfg(windows)]
    {
        if !candidate.exists() {
            if let Ok(local) = env::var("LOCALAPPDATA") {
                let installer_path = PathBuf::from(local)
                    .join("CommandCore")
                    .join("State")
                    .join("update-trust.json");
                if installer_path.exists() {
                    return installer_path;
                }
            }
        }
    }
    candidate
}

fn valid_ed25519_b64(raw: &str) -> bool {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD
        .decode(raw.trim())
        .map(|b| b.len() == 32)
        .unwrap_or(false)
}

fn valid_https_origin(raw: &str) -> Option<String> {
    let clean = raw.trim().trim_end_matches('/').to_ascii_lowercase();
    let parsed = url::Url::parse(&clean).ok()?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    Some(clean)
}

fn apply_update_trust_fallback(out: &mut LocalPolicy) {
    if !out.update_public_key_b64.is_empty() && !out.update_manifest_origins.is_empty() {
        return;
    }
    let path = update_trust_path();
    if let Ok(meta) = fs::symlink_metadata(&path) {
        let base_safe = meta.is_file() && !meta.file_type().is_symlink() && meta.len() <= 16_384;
        #[cfg(unix)]
        let safe = {
            use std::os::unix::fs::MetadataExt;
            base_safe
                && [0, nix::unistd::geteuid().as_raw()].contains(&meta.uid())
                && meta.mode() & 0o022 == 0
        };
        #[cfg(not(unix))]
        let safe = base_safe;
        if safe {
            if let Ok(bytes) = fs::read(&path) {
                if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                    if out.update_public_key_b64.is_empty() {
                        if let Some(k) = v.get("update_public_key_b64").and_then(Value::as_str) {
                            if valid_ed25519_b64(k) {
                                out.update_public_key_b64 = k.trim().to_string();
                            }
                        }
                    }
                    if out.update_manifest_origins.is_empty() {
                        if let Some(arr) =
                            v.get("update_manifest_origins").and_then(Value::as_array)
                        {
                            for item in arr {
                                if let Some(s) = item.as_str().and_then(valid_https_origin) {
                                    out.update_manifest_origins.insert(s);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if out.update_public_key_b64.is_empty() {
        if let Ok(k) = env::var("COMMANDCORE_RELEASE_PUBLIC_KEY_B64") {
            if valid_ed25519_b64(&k) {
                out.update_public_key_b64 = k.trim().to_string();
            }
        }
    }
    if out.update_manifest_origins.is_empty() {
        if let Ok(raw) = env::var("COMMANDCORE_UPDATE_MANIFEST_ORIGIN") {
            for part in raw.split(',') {
                if let Some(origin) = valid_https_origin(part) {
                    out.update_manifest_origins.insert(origin);
                }
            }
        }
    }
}

fn read_policy(path: &Path, required: bool) -> Result<Option<Value>, Box<dyn std::error::Error>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        other => {
            let meta = other?;
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err("invalid file".into());
            }
        }
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let mut file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > 1_048_576 {
        return Err("invalid size".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if ![0, nix::unistd::geteuid().as_raw()].contains(&meta.uid()) || meta.mode() & 0o022 != 0 {
            return Err("untrusted file".into());
        }
    }
    let mut bytes = Vec::new();
    file.by_ref().take(1_048_577).read_to_end(&mut bytes)?;
    let value: Value = serde_json::from_slice(&bytes)?;
    let profile = value
        .get("configured_max_permission_profile")
        .and_then(Value::as_str)
        .ok_or("missing profile")?;
    if !["READ_ONLY", "STANDARD", "FULL_CONTROL"].contains(&profile) {
        return Err("invalid profile".into());
    }
    if value
        .get("remote_jobs_enabled")
        .is_some_and(|v| !v.is_boolean())
    {
        return Err("invalid remote jobs policy".into());
    }
    if required
        || path == Path::new("/etc/commandcore/agent-policy.json")
        || path == Path::new(r"C:\ProgramData\CommandCore\agent-policy.json")
        || profile == "FULL_CONTROL"
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != 0 {
                return Err("root policy required".into());
            }
            let absolute = if path.is_absolute() {
                path.to_path_buf()
            } else {
                env::current_dir()?.join(path)
            };
            for parent in absolute.parent().ok_or("no parent")?.ancestors() {
                let m = fs::symlink_metadata(parent)?;
                if !m.is_dir()
                    || m.file_type().is_symlink()
                    || m.uid() != 0
                    || (m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0)
                {
                    return Err("untrusted directory".into());
                }
            }
        }
        #[cfg(all(windows, feature = "windows-helper-ipc-experimental"))]
        {
            use std::os::windows::{
                fs::{MetadataExt, OpenOptionsExt},
                io::AsRawHandle,
            };
            use windows_sys::Win32::Storage::FileSystem::{
                GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
                FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_SHARE_WRITE,
            };
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err("untrusted policy reparse point".into());
            }
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
                || info.nNumberOfLinks != 1
            {
                return Err("untrusted policy link count".into());
            }
            let parent_path = path.parent().ok_or("no policy parent")?;
            let parent_dir = fs::OpenOptions::new()
                .access_mode(FILE_GENERIC_READ)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
                .open(parent_path)
                .map_err(|_| "unreadable Windows policy directory")?;
            let parent_meta = parent_dir.metadata()?;
            if !parent_meta.is_dir()
                || parent_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err("untrusted Windows policy directory".into());
            }
            crate::windows_helper_config::check_acl(
                &parent_dir,
                true,
                crate::windows_helper_config::Readers::NonPrivilegedReadExecute,
            )
            .map_err(|_| "untrusted Windows policy directory ACL")?;
            crate::windows_helper_config::check_acl(
                &file,
                true,
                crate::windows_helper_config::Readers::NonPrivilegedReadExecute,
            )
            .map_err(|_| "untrusted Windows policy ACL")?;
        }
        #[cfg(not(any(unix, all(windows, feature = "windows-helper-ipc-experimental"))))]
        {
            return Err("root trust unavailable".into());
        }
    }
    Ok(Some(value))
}

fn constrain_environment(mut policy: LocalPolicy) -> LocalPolicy {
    if let Ok(ceiling) = env::var("COMMANDCORE_AGENT_MAX_PERMISSION_PROFILE") {
        policy.configured_max = policy
            .configured_max
            .min(PermissionProfile::parse(&ceiling));
    }
    policy
}

pub fn is_allowed(profile: PermissionProfile, tool: &str) -> bool {
    const READ: &[&str] = &[
        "fs.list",
        "fs.stat",
        "fs.read",
        "fs.search",
        "process.list",
        "process.status",
        "process.output",
        "system.info",
        "system.metrics",
        "transfer.download",
        "git.status",
        "git.diff",
        "git.log",
        "agent.update.status",
        "desktop.windows",
        "screen.capture",
        "clipboard.read",
    ];
    const STANDARD: &[&str] = &[
        "fs.write",
        "fs.patch",
        "fs.copy",
        "fs.move",
        "fs.delete",
        "shell.exec",
        "process.start",
        "process.stop",
        "transfer.upload",
        "git.run",
        "desktop.pause",
        "desktop.focus",
        "mouse.move",
        "mouse.scroll",
        "mouse.drag",
        "mouse.click",
        "keyboard.type",
        "keyboard.keypress",
        "clipboard.write",
    ];
    const FULL: &[&str] = &[
        "services.manage",
        "package.install",
        "system.reboot",
        "system.shutdown",
        "docker.ps",
        "docker.inspect",
        "docker.logs",
        "docker.exec",
        "docker.run",
        "agent.update.stage",
        "agent.update.activate",
        "agent.update.rollback",
    ];
    READ.contains(&tool)
        || profile >= PermissionProfile::Standard && STANDARD.contains(&tool)
        || profile >= PermissionProfile::FullControl && FULL.contains(&tool)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn present_invalid_policy_fails_closed() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("policy.json");
        for text in [
            "{",
            "[]",
            "{}",
            r#"{"configured_max_permission_profile":"invalid"}"#,
        ] {
            fs::write(&path, text).unwrap();
            let policy = load_policy_at(&path);
            assert_eq!(policy.configured_max, PermissionProfile::ReadOnly);
            assert!(policy.policy_error.is_some());
        }
        fs::remove_file(&path).unwrap();
        let policy = load_policy_at(&path);
        assert!(policy.configured_max <= PermissionProfile::Standard);
        assert!(policy.policy_error.is_none());
    }

    #[test]
    fn required_missing_policy_disables_remote_jobs() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("missing");
        let policy = load_policy_at_with_requirement(&path, true);
        assert!(!policy.remote_jobs_enabled);
        assert_eq!(policy.configured_max, PermissionProfile::ReadOnly);
        assert!(policy.policy_error.is_some());
    }

    #[test]
    fn local_pause_and_invalid_flag_disable_remote_jobs() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("policy.json");
        for flag in ["false", "\"false\"", "0", "null"] {
            fs::write(
                &path,
                format!(
                    r#"{{"configured_max_permission_profile":"STANDARD","remote_jobs_enabled":{flag}}}"#
                ),
            )
            .unwrap();
            let policy = load_policy_at_with_requirement(&path, false);
            assert!(!policy.remote_jobs_enabled);
            assert_eq!(policy.policy_error.is_some(), flag != "false");
        }
        fs::write(
            &path,
            r#"{"configured_max_permission_profile":"STANDARD","remote_jobs_enabled":true}"#,
        )
        .unwrap();
        assert!(load_policy_at_with_requirement(&path, false).remote_jobs_enabled);
    }

    #[test]
    fn valid_read_only_and_standard() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("policy.json");
        for expected in [PermissionProfile::ReadOnly, PermissionProfile::Standard] {
            fs::write(
                &path,
                format!(
                    r#"{{"configured_max_permission_profile":"{}"}}"#,
                    expected.as_str()
                ),
            )
            .unwrap();
            let policy = load_policy_at(&path);
            assert!(policy.configured_max <= expected);
            assert!(policy.policy_error.is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_permissions_and_links_fail_closed() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("policy.json");
        fs::write(&path, r#"{"configured_max_permission_profile":"STANDARD"}"#).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(load_policy_at(&path).policy_error.is_some());
        let link = root.path().join("link");
        symlink(&path, &link).unwrap();
        assert!(load_policy_at(&link).policy_error.is_some());
        fs::remove_file(path).unwrap();
        assert!(load_policy_at(&link).policy_error.is_some());
    }

    #[test]
    fn update_trust_fallback_loads_valid_owner_file_and_rejects_invalid_values() {
        let dir = tempfile::tempdir().unwrap();
        let trust_file = dir.path().join("update-trust.json");
        let valid_key = "YjnNiMtQFxG7MhHwXLK4SDD2AiyTjgFVvqoS0t/whWE=";
        fs::write(
            &trust_file,
            serde_json::json!({
                "update_public_key_b64": valid_key,
                "update_manifest_origins": [
                    "https://CommandCore.App/",
                    "http://insecure.example.com",
                    "https://commandcore.app/with-path"
                ]
            })
            .to_string(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&trust_file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let _guard = ENV_LOCK.lock().unwrap();
        env::set_var("COMMANDCORE_AGENT_UPDATE_TRUST_PATH", &trust_file);
        let mut out = LocalPolicy::default();
        apply_update_trust_fallback(&mut out);
        assert_eq!(out.update_public_key_b64, valid_key);
        assert_eq!(out.update_manifest_origins.len(), 1);
        assert!(out
            .update_manifest_origins
            .contains("https://commandcore.app"));

        let mut preset = LocalPolicy {
            update_public_key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            ..LocalPolicy::default()
        };
        preset
            .update_manifest_origins
            .insert("https://pinned.example.org".into());
        apply_update_trust_fallback(&mut preset);
        assert_eq!(
            preset.update_public_key_b64,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        );
        assert!(preset
            .update_manifest_origins
            .contains("https://pinned.example.org"));
        assert!(!preset
            .update_manifest_origins
            .contains("https://commandcore.app"));
        env::remove_var("COMMANDCORE_AGENT_UPDATE_TRUST_PATH");
    }

    #[test]
    fn invalid_policy_fails_closed_while_preserving_update_trust_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let policy_file = dir.path().join("policy.json");
        fs::write(&policy_file, "not valid json").unwrap();
        let trust_file = dir.path().join("update-trust.json");
        let valid_key = "YjnNiMtQFxG7MhHwXLK4SDD2AiyTjgFVvqoS0t/whWE=";
        fs::write(
            &trust_file,
            serde_json::json!({
                "update_public_key_b64": valid_key,
                "update_manifest_origins": ["https://commandcore.app"]
            })
            .to_string(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&trust_file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let _guard = ENV_LOCK.lock().unwrap();
        env::set_var("COMMANDCORE_AGENT_UPDATE_TRUST_PATH", &trust_file);
        let policy = load_policy_at(&policy_file);
        env::remove_var("COMMANDCORE_AGENT_UPDATE_TRUST_PATH");
        assert_eq!(policy.configured_max, PermissionProfile::ReadOnly);
        assert!(!policy.remote_jobs_enabled);
        assert_eq!(
            policy.policy_error.as_deref(),
            Some("invalid_or_unreadable_or_untrusted")
        );
        assert_eq!(policy.update_public_key_b64, valid_key);
        assert!(policy
            .update_manifest_origins
            .contains("https://commandcore.app"));
    }

    #[test]
    fn full_control_requires_trusted_root() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("policy.json");
        fs::write(
            &path,
            r#"{"configured_max_permission_profile":"FULL_CONTROL"}"#,
        )
        .unwrap();
        let policy = load_policy_at(&path);
        #[cfg(unix)]
        if nix::unistd::geteuid().is_root() {
            assert!(policy.policy_error.is_none());
            return;
        }
        assert_eq!(policy.configured_max, PermissionProfile::ReadOnly);
        assert!(policy.policy_error.is_some());
    }
}
