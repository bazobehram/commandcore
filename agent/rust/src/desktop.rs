//! Interactive desktop/GUI capabilities and tool execution for Linux and Windows.
//!
//! Always runs inside the interactive user agent session, never inside a
//! root/LocalSystem privileged helper (Session 0 on Windows has no user desktop
//! and root on Linux does not own the user's display server).
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::{json, Value};
use std::{env, path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};

pub fn is_session_tool(tool: &str) -> bool {
    matches!(
        tool,
        "desktop.windows"
            | "desktop.focus"
            | "desktop.pause"
            | "screen.capture"
            | "mouse.move"
            | "mouse.click"
            | "mouse.drag"
            | "mouse.scroll"
            | "keyboard.type"
            | "keyboard.keypress"
            | "clipboard.read"
            | "clipboard.write"
    )
}

#[cfg(not(windows))]
fn command_exists(name: &str) -> bool {
    env::var_os("PATH")
        .map(|paths| env::split_paths(&paths).any(|p| p.join(name).is_file()))
        .unwrap_or(false)
}

fn desktop_explicitly_disabled() -> bool {
    env::var("COMMANDCORE_DESKTOP_ENABLED")
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"))
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn discovered_xdg_runtime_dir() -> Option<String> {
    if let Ok(v) = env::var("XDG_RUNTIME_DIR") {
        if !v.trim().is_empty() && Path::new(&v).is_dir() {
            return Some(v);
        }
    }
    let fallback = format!("/run/user/{}", nix::unistd::geteuid().as_raw());
    if Path::new(&fallback).is_dir() {
        return Some(fallback);
    }
    None
}

#[cfg(not(windows))]
fn discovered_wayland_display() -> Option<String> {
    if let Ok(v) = env::var("WAYLAND_DISPLAY") {
        if !v.trim().is_empty() {
            return Some(v);
        }
    }
    if let Some(runtime_dir) = discovered_xdg_runtime_dir() {
        if let Ok(entries) = std::fs::read_dir(&runtime_dir) {
            let mut names: Vec<String> = entries
                .flatten()
                .filter_map(|e| e.file_name().to_str().map(ToOwned::to_owned))
                .filter(|n| n.starts_with("wayland-") && !n.ends_with(".lock"))
                .collect();
            names.sort();
            if let Some(first) = names.into_iter().next() {
                return Some(first);
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn discovered_xauthority() -> Option<String> {
    if let Ok(v) = env::var("XAUTHORITY") {
        if !v.trim().is_empty() && Path::new(&v).is_file() {
            return Some(v);
        }
    }
    if let Some(runtime_dir) = discovered_xdg_runtime_dir() {
        let gdm = Path::new(&runtime_dir).join("gdm").join("Xauthority");
        if gdm.is_file() {
            return Some(gdm.to_string_lossy().to_string());
        }
        if let Ok(entries) = std::fs::read_dir(&runtime_dir) {
            let mut mutter: Vec<String> = entries
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_str()?.to_owned();
                    if name.starts_with(".mutter-Xwaylandauth.") && e.path().is_file() {
                        Some(e.path().to_string_lossy().to_string())
                    } else {
                        None
                    }
                })
                .collect();
            mutter.sort();
            if let Some(first) = mutter.into_iter().next() {
                return Some(first);
            }
        }
    }
    if let Ok(home) = env::var("HOME") {
        let home_xauth = Path::new(&home).join(".Xauthority");
        if home_xauth.is_file() {
            return Some(home_xauth.to_string_lossy().to_string());
        }
    }
    None
}

#[cfg(not(windows))]
fn discovered_x11_display() -> Option<String> {
    if let Ok(v) = env::var("DISPLAY") {
        if !v.trim().is_empty() {
            return Some(v);
        }
    }
    if let Ok(entries) = std::fs::read_dir("/tmp/.X11-unix") {
        let mut nums: Vec<u32> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(ToOwned::to_owned))
            .filter_map(|n| n.strip_prefix('X').and_then(|s| s.parse::<u32>().ok()))
            .collect();
        nums.sort_unstable();
        if let Some(first) = nums.into_iter().next() {
            return Some(format!(":{first}"));
        }
    }
    None
}

#[cfg(not(windows))]
fn has_graphical_session() -> bool {
    discovered_wayland_display().is_some() || discovered_x11_display().is_some()
}

#[cfg(windows)]
fn has_graphical_session() -> bool {
    // Interactive user sessions run outside Session 0 (services run in Session 0).
    // Check SESSIONNAME or WTS session id when available.
    if let Ok(name) = env::var("SESSIONNAME") {
        if !name.trim().is_empty() && !name.eq_ignore_ascii_case("Services") {
            return true;
        }
    }
    !env::var("USERPROFILE")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .contains("systemprofile")
}

pub fn desktop_capabilities() -> Value {
    if desktop_explicitly_disabled() {
        return json!({
            "desktop": false,
            "screen": false,
            "keyboard": false,
            "mouse": false,
            "clipboard": false,
        });
    }
    #[cfg(windows)]
    {
        let active = has_graphical_session();
        json!({
            "desktop": active,
            "screen": active,
            "keyboard": active,
            "mouse": active,
            "clipboard": active,
        })
    }
    #[cfg(not(windows))]
    {
        let session = has_graphical_session();
        let xdotool = command_exists("xdotool");
        let wtype = command_exists("wtype");
        let screenshot = command_exists("grim")
            || command_exists("gnome-screenshot")
            || command_exists("import")
            || command_exists("scrot");
        let clipboard = command_exists("wl-copy")
            || command_exists("wl-paste")
            || command_exists("xclip")
            || command_exists("xsel");
        let windows = command_exists("wmctrl") || xdotool;
        json!({
            "desktop": session && windows,
            "screen": session && screenshot,
            "keyboard": session && (xdotool || wtype),
            "mouse": session && xdotool,
            "clipboard": session && clipboard,
        })
    }
}

async fn run_argv(
    program: &str,
    args: &[&str],
    stdin_text: Option<&str>,
) -> Result<(i32, Vec<u8>, Vec<u8>)> {
    let mut cmd = Command::new(program);
    #[cfg(not(windows))]
    {
        if env::var_os("XDG_RUNTIME_DIR").is_none() {
            if let Some(rd) = discovered_xdg_runtime_dir() {
                cmd.env("XDG_RUNTIME_DIR", rd);
            }
        }
        if env::var_os("WAYLAND_DISPLAY").is_none() {
            if let Some(wd) = discovered_wayland_display() {
                cmd.env("WAYLAND_DISPLAY", wd);
            }
        }
        if env::var_os("DISPLAY").is_none() {
            if let Some(d) = discovered_x11_display() {
                cmd.env("DISPLAY", d);
            }
        }
        if env::var_os("XAUTHORITY").is_none() {
            if let Some(xa) = discovered_xauthority() {
                cmd.env("XAUTHORITY", xa);
            }
        }
    }
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if stdin_text.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn()?;
    if let Some(input) = stdin_text {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes()).await?;
            stdin.shutdown().await?;
        }
    }
    let out = timeout(Duration::from_secs(20), child.wait_with_output())
        .await
        .map_err(|_| anyhow!("desktop command timed out"))??;
    Ok((out.status.code().unwrap_or(-1), out.stdout, out.stderr))
}

#[cfg(windows)]
async fn run_powershell(script: &str) -> Result<(i32, Vec<u8>, Vec<u8>)> {
    run_argv(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
        None,
    )
    .await
}

pub async fn windows_list() -> Result<Value> {
    #[cfg(windows)]
    {
        let (rc, out, err) = run_powershell(
            "Get-Process | Where-Object {$_.MainWindowTitle} | Select-Object Id,ProcessName,MainWindowTitle | ConvertTo-Json -Compress",
        )
        .await?;
        if rc != 0 {
            return Err(anyhow!("{}", String::from_utf8_lossy(&err)));
        }
        let raw = String::from_utf8_lossy(&out);
        let trimmed = raw.trim();
        let data: Value = if trimmed.is_empty() {
            json!([])
        } else {
            serde_json::from_str(trimmed)?
        };
        let list = if data.is_array() { data } else { json!([data]) };
        Ok(json!({"windows": list}))
    }
    #[cfg(not(windows))]
    {
        if command_exists("wmctrl") {
            let (rc, out, err) = run_argv("wmctrl", &["-lp"], None).await?;
            if rc != 0 {
                return Err(anyhow!("{}", String::from_utf8_lossy(&err)));
            }
            let mut rows = Vec::new();
            for line in String::from_utf8_lossy(&out).lines() {
                let parts: Vec<&str> = line.splitn(5, char::is_whitespace).collect();
                if parts.len() >= 5 {
                    let clean: Vec<&str> = line.split_whitespace().collect();
                    if clean.len() >= 5 {
                        rows.push(json!({
                            "window_id": clean[0],
                            "desktop": clean[1],
                            "pid": clean[2].parse::<i64>().ok(),
                            "host": clean[3],
                            "title": clean[4..].join(" "),
                        }));
                    }
                }
            }
            return Ok(json!({"windows": rows}));
        }
        Err(anyhow!("window_enumeration_backend_unavailable"))
    }
}

pub async fn screenshot() -> Result<Value> {
    let tmp = env::temp_dir().join(format!("cc-screen-{}.png", uuid::Uuid::new_v4()));
    let path_str = tmp.to_string_lossy().to_string();
    let result: Result<Value> = async {
        #[cfg(windows)]
        let (rc, _, err) = {
            let esc = path_str.replace('\'', "''");
            let script = format!(
                "Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; \
                 $b=[System.Windows.Forms.SystemInformation]::VirtualScreen; \
                 $i=New-Object System.Drawing.Bitmap $b.Width,$b.Height; \
                 $g=[System.Drawing.Graphics]::FromImage($i); \
                 $g.CopyFromScreen($b.Left,$b.Top,0,0,$i.Size); \
                 $i.Save('{esc}',[System.Drawing.Imaging.ImageFormat]::Png); \
                 $g.Dispose(); $i.Dispose()"
            );
            run_powershell(&script).await?
        };
        #[cfg(not(windows))]
        let (rc, _, err) = if command_exists("grim") {
            run_argv("grim", &[&path_str], None).await?
        } else if command_exists("gnome-screenshot") {
            run_argv("gnome-screenshot", &["-f", &path_str], None).await?
        } else if command_exists("import") {
            run_argv("import", &["-window", "root", &path_str], None).await?
        } else if command_exists("scrot") {
            run_argv("scrot", &["-o", &path_str], None).await?
        } else {
            return Err(anyhow!("screenshot_backend_unavailable"));
        };
        if rc != 0 {
            return Err(anyhow!("{}", String::from_utf8_lossy(&err)));
        }
        let bytes = tokio::fs::read(&tmp).await?;
        Ok(json!({
            "mime_type": "image/png",
            "data_base64": B64.encode(&bytes),
            "bytes": bytes.len(),
        }))
    }
    .await;
    let _ = tokio::fs::remove_file(Path::new(&tmp)).await;
    result
}

pub async fn mouse_click(x: i64, y: i64, button: &str, double: bool) -> Result<Value> {
    #[cfg(windows)]
    let (rc, _, err) = {
        let (down, up) = match button {
            "right" => ("0x0008", "0x0010"),
            "middle" => ("0x0020", "0x0040"),
            _ => ("0x0002", "0x0004"),
        };
        let count = if double { 2 } else { 1 };
        let script = format!(
            "Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; \
             public class CCU {{ [DllImport(\"user32.dll\")] public static extern bool SetCursorPos(int X,int Y); \
             [DllImport(\"user32.dll\")] public static extern void mouse_event(uint f,uint dx,uint dy,uint d,UIntPtr e); }}'; \
             [CCU]::SetCursorPos({x},{y})|Out-Null; \
             1..{count}|%{{[CCU]::mouse_event({down},0,0,0,[UIntPtr]::Zero);[CCU]::mouse_event({up},0,0,0,[UIntPtr]::Zero)}}"
        );
        run_powershell(&script).await?
    };
    #[cfg(not(windows))]
    let (rc, _, err) = if command_exists("xdotool") {
        let btn = match button {
            "middle" => "2",
            "right" => "3",
            _ => "1",
        };
        let xs = x.to_string();
        let ys = y.to_string();
        let mut args = vec!["mousemove", "--sync", &xs, &ys, "click"];
        if double {
            args.extend_from_slice(&["--repeat", "2", "--delay", "80"]);
        }
        args.push(btn);
        run_argv("xdotool", &args, None).await?
    } else {
        return Err(anyhow!("mouse_backend_unavailable"));
    };
    if rc != 0 {
        return Err(anyhow!("{}", String::from_utf8_lossy(&err)));
    }
    Ok(json!({"x": x, "y": y, "button": button, "double": double}))
}

pub async fn type_text(text: &str) -> Result<Value> {
    #[cfg(windows)]
    let (rc, _, err) = {
        let mut literal = String::with_capacity(text.len());
        for ch in text.chars() {
            if "+^%~(){}[]".contains(ch) {
                literal.push('{');
                literal.push(ch);
                literal.push('}');
            } else {
                literal.push(ch);
            }
        }
        let utf16: Vec<u8> = literal
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let enc = B64.encode(utf16);
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
             $s=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{enc}')); \
             [System.Windows.Forms.SendKeys]::SendWait($s)"
        );
        run_powershell(&script).await?
    };
    #[cfg(not(windows))]
    let (rc, _, err) = if command_exists("xdotool") {
        run_argv(
            "xdotool",
            &["type", "--clearmodifiers", "--delay", "1", "--", text],
            None,
        )
        .await?
    } else if command_exists("wtype") {
        run_argv("wtype", &["--", text], None).await?
    } else {
        return Err(anyhow!("keyboard_backend_unavailable"));
    };
    if rc != 0 {
        return Err(anyhow!("{}", String::from_utf8_lossy(&err)));
    }
    Ok(json!({"characters": text.chars().count()}))
}

pub async fn keypress(keys: &[String]) -> Result<Value> {
    if keys.is_empty() {
        return Err(anyhow!("keys_required"));
    }
    #[cfg(windows)]
    let (rc, _, err) = {
        let mut seq = String::new();
        for k in keys {
            let up = k.to_ascii_uppercase();
            match up.as_str() {
                "CTRL" => seq.push('^'),
                "ALT" => seq.push('%'),
                "SHIFT" => seq.push('+'),
                "ENTER" => seq.push_str("{ENTER}"),
                "TAB" => seq.push_str("{TAB}"),
                "ESC" => seq.push_str("{ESC}"),
                "DELETE" => seq.push_str("{DELETE}"),
                "BACKSPACE" => seq.push_str("{BACKSPACE}"),
                _ if k.chars().count() == 1 => seq.push_str(k),
                _ => {
                    seq.push('{');
                    seq.push_str(&up);
                    seq.push('}');
                }
            }
        }
        let esc = seq.replace('\'', "''");
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
             [System.Windows.Forms.SendKeys]::SendWait('{esc}')"
        );
        run_powershell(&script).await?
    };
    #[cfg(not(windows))]
    let (rc, _, err) = if command_exists("xdotool") {
        let joined = keys.join("+");
        run_argv("xdotool", &["key", "--clearmodifiers", &joined], None).await?
    } else {
        return Err(anyhow!("keyboard_backend_unavailable"));
    };
    if rc != 0 {
        return Err(anyhow!("{}", String::from_utf8_lossy(&err)));
    }
    Ok(json!({"keys": keys}))
}

pub async fn clipboard_read() -> Result<Value> {
    #[cfg(windows)]
    let (rc, out, err) = run_powershell("Get-Clipboard -Raw").await?;
    #[cfg(not(windows))]
    let (rc, out, err) = if command_exists("wl-paste") {
        run_argv("wl-paste", &["--no-newline"], None).await?
    } else if command_exists("xclip") {
        run_argv("xclip", &["-selection", "clipboard", "-o"], None).await?
    } else if command_exists("xsel") {
        run_argv("xsel", &["--clipboard", "--output"], None).await?
    } else {
        return Err(anyhow!("clipboard_backend_unavailable"));
    };
    if rc != 0 {
        return Err(anyhow!("{}", String::from_utf8_lossy(&err)));
    }
    Ok(json!({"text": String::from_utf8_lossy(&out)}))
}

pub async fn clipboard_write(text: &str) -> Result<Value> {
    #[cfg(windows)]
    let (rc, _, err) = {
        let utf16: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let enc = B64.encode(utf16);
        let script = format!(
            "$s=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{enc}')); \
             Set-Clipboard -Value $s"
        );
        run_powershell(&script).await?
    };
    #[cfg(not(windows))]
    let (rc, _, err) = if command_exists("wl-copy") {
        run_argv("wl-copy", &[], Some(text)).await?
    } else if command_exists("xclip") {
        run_argv("xclip", &["-selection", "clipboard"], Some(text)).await?
    } else if command_exists("xsel") {
        run_argv("xsel", &["--clipboard", "--input"], Some(text)).await?
    } else {
        return Err(anyhow!("clipboard_backend_unavailable"));
    };
    if rc != 0 {
        return Err(anyhow!("{}", String::from_utf8_lossy(&err)));
    }
    Ok(json!({"characters": text.chars().count()}))
}

pub async fn window_focus(window_id: &str) -> Result<Value> {
    let clean = window_id.trim();
    if clean.is_empty()
        || clean.len() > 64
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, 'x' | 'X' | '-' | '_'))
    {
        return Err(anyhow!("invalid_window_id"));
    }
    #[cfg(windows)]
    let (rc, _, err) = {
        let script = format!(
            "Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; \
             public class CCFocus {{ [DllImport(\"user32.dll\")] public static extern bool SetForegroundWindow(IntPtr h); }}'; \
             $p = Get-Process -Id {clean} -ErrorAction Stop; \
             if ($p.MainWindowHandle -eq 0) {{ throw 'no_main_window' }}; \
             [CCFocus]::SetForegroundWindow($p.MainWindowHandle) | Out-Null"
        );
        run_powershell(&script).await?
    };
    #[cfg(not(windows))]
    let (rc, _, err) = if command_exists("wmctrl") {
        run_argv("wmctrl", &["-i", "-a", clean], None).await?
    } else if command_exists("xdotool") {
        run_argv("xdotool", &["windowactivate", "--sync", clean], None).await?
    } else {
        return Err(anyhow!("window_focus_backend_unavailable"));
    };
    if rc != 0 {
        return Err(anyhow!("{}", String::from_utf8_lossy(&err)));
    }
    Ok(json!({"window_id": clean, "focused": true}))
}

pub async fn pause() -> Result<Value> {
    Ok(json!({"paused": true, "note": "Local desktop automation paused."}))
}

pub async fn mouse_move(x: i64, y: i64) -> Result<Value> {
    #[cfg(windows)]
    let (rc, _, err) = {
        let script = format!(
            "Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; \
             public class CCMove {{ [DllImport(\"user32.dll\")] public static extern bool SetCursorPos(int X,int Y); }}'; \
             [CCMove]::SetCursorPos({x},{y}) | Out-Null"
        );
        run_powershell(&script).await?
    };
    #[cfg(not(windows))]
    let (rc, _, err) = if command_exists("xdotool") {
        let xs = x.to_string();
        let ys = y.to_string();
        run_argv("xdotool", &["mousemove", "--sync", &xs, &ys], None).await?
    } else {
        return Err(anyhow!("mouse_backend_unavailable"));
    };
    if rc != 0 {
        return Err(anyhow!("{}", String::from_utf8_lossy(&err)));
    }
    Ok(json!({"x": x, "y": y}))
}

pub async fn mouse_drag(
    from_x: i64,
    from_y: i64,
    to_x: i64,
    to_y: i64,
    button: &str,
) -> Result<Value> {
    #[cfg(windows)]
    let (rc, _, err) = {
        let (down, up) = match button {
            "right" => ("0x0008", "0x0010"),
            "middle" => ("0x0020", "0x0040"),
            _ => ("0x0002", "0x0004"),
        };
        let script = format!(
            "Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; \
             public class CCDrag {{ [DllImport(\"user32.dll\")] public static extern bool SetCursorPos(int X,int Y); \
             [DllImport(\"user32.dll\")] public static extern void mouse_event(uint f,uint dx,uint dy,uint d,UIntPtr e); }}'; \
             [CCDrag]::SetCursorPos({from_x},{from_y})|Out-Null; \
             [CCDrag]::mouse_event({down},0,0,0,[UIntPtr]::Zero); \
             Start-Sleep -Milliseconds 60; \
             [CCDrag]::SetCursorPos({to_x},{to_y})|Out-Null; \
             Start-Sleep -Milliseconds 60; \
             [CCDrag]::mouse_event({up},0,0,0,[UIntPtr]::Zero)"
        );
        run_powershell(&script).await?
    };
    #[cfg(not(windows))]
    let (rc, _, err) = if command_exists("xdotool") {
        let btn = match button {
            "middle" => "2",
            "right" => "3",
            _ => "1",
        };
        let fx = from_x.to_string();
        let fy = from_y.to_string();
        let tx = to_x.to_string();
        let ty = to_y.to_string();
        run_argv(
            "xdotool",
            &[
                "mousemove",
                "--sync",
                &fx,
                &fy,
                "mousedown",
                btn,
                "mousemove",
                "--sync",
                &tx,
                &ty,
                "mouseup",
                btn,
            ],
            None,
        )
        .await?
    } else {
        return Err(anyhow!("mouse_backend_unavailable"));
    };
    if rc != 0 {
        return Err(anyhow!("{}", String::from_utf8_lossy(&err)));
    }
    Ok(json!({
        "from_x": from_x,
        "from_y": from_y,
        "to_x": to_x,
        "to_y": to_y,
        "button": button,
    }))
}

pub async fn mouse_scroll(direction: &str, steps: i64) -> Result<Value> {
    let dir = direction.trim().to_ascii_lowercase();
    let count = steps.clamp(1, 50);
    #[cfg(windows)]
    let (rc, _, err) = {
        let (flag, delta): (&str, i64) = match dir.as_str() {
            "up" => ("0x0800", 120 * count),
            "down" => ("0x0800", -120 * count),
            "right" => ("0x1000", 120 * count),
            "left" => ("0x1000", -120 * count),
            _ => return Err(anyhow!("invalid_scroll_direction")),
        };
        let script = format!(
            "Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; \
             public class CCScroll {{ [DllImport(\"user32.dll\")] public static extern void mouse_event(uint f,uint dx,uint dy,int d,UIntPtr e); }}'; \
             [CCScroll]::mouse_event({flag},0,0,{delta},[UIntPtr]::Zero)"
        );
        run_powershell(&script).await?
    };
    #[cfg(not(windows))]
    let (rc, _, err) = if command_exists("xdotool") {
        let btn = match dir.as_str() {
            "up" => "4",
            "down" => "5",
            "left" => "6",
            "right" => "7",
            _ => return Err(anyhow!("invalid_scroll_direction")),
        };
        let reps = count.to_string();
        run_argv("xdotool", &["click", "--repeat", &reps, btn], None).await?
    } else {
        return Err(anyhow!("mouse_backend_unavailable"));
    };
    if rc != 0 {
        return Err(anyhow!("{}", String::from_utf8_lossy(&err)));
    }
    Ok(json!({"direction": dir, "steps": count}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_tools_stay_interactive() {
        for tool in [
            "desktop.windows",
            "desktop.focus",
            "desktop.pause",
            "screen.capture",
            "mouse.move",
            "mouse.click",
            "mouse.drag",
            "mouse.scroll",
            "keyboard.type",
            "keyboard.keypress",
            "clipboard.read",
            "clipboard.write",
        ] {
            assert!(is_session_tool(tool));
        }
        assert!(!is_session_tool("shell.exec"));
        assert!(!is_session_tool("services.manage"));
    }

    #[test]
    fn desktop_capabilities_returns_all_five_booleans() {
        let caps = desktop_capabilities();
        for key in ["desktop", "screen", "keyboard", "mouse", "clipboard"] {
            assert!(caps.get(key).and_then(Value::as_bool).is_some(), "{key}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn xauthority_discovery_finds_gdm_and_mutter_cookies() {
        let dir = tempfile::tempdir().unwrap();
        let gdm = dir.path().join("gdm");
        std::fs::create_dir_all(&gdm).unwrap();
        let cookie = gdm.join("Xauthority");
        std::fs::write(&cookie, b"test-cookie").unwrap();
        let prev_rt = env::var_os("XDG_RUNTIME_DIR");
        let prev_xa = env::var_os("XAUTHORITY");
        env::set_var("XDG_RUNTIME_DIR", dir.path());
        env::remove_var("XAUTHORITY");
        assert_eq!(
            discovered_xauthority().as_deref(),
            Some(cookie.to_string_lossy().as_ref())
        );
        std::fs::remove_file(&cookie).unwrap();
        let mutter = dir.path().join(".mutter-Xwaylandauth.TEST1");
        std::fs::write(&mutter, b"mutter-cookie").unwrap();
        assert_eq!(
            discovered_xauthority().as_deref(),
            Some(mutter.to_string_lossy().as_ref())
        );
        match prev_rt {
            Some(v) => env::set_var("XDG_RUNTIME_DIR", v),
            None => env::remove_var("XDG_RUNTIME_DIR"),
        }
        match prev_xa {
            Some(v) => env::set_var("XAUTHORITY", v),
            None => env::remove_var("XAUTHORITY"),
        }
    }
}
