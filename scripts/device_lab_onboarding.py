"""Release-specific evidence for isolated native Linux installer acceptance."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = (
    "real_agent_cli",
    "signed_installer",
    "local_key",
    "explicit_grant",
    "wrong_code_denied",
    "unrelated_account_approval_denied",
    "single_use",
    "lost_claim_response_recovery",
    "outbound_websocket",
    "read",
    "standard_shell",
    "panel_permission_roundtrip",
    "read_only_blocks_existing_selection",
    "full_control_without_helper_denied",
    "filesystem_write_read_delete",
    "system_info_metrics",
    "managed_process_lifecycle",
    "binary_transfer",
    "git",
    "agent_restart",
    "server_restart",
    "managed_process_survives_transport_reconnect",
    "managed_process_survives_agent_restart",
    "revocation_preserves_local_workload",
    "revoke_visibility",
    "scoped_uninstall_and_reenroll",
)
LIMITS = [
    "fixture signing keys, JWT/JWKS and loopback server; no production credentials",
    "actual candidate installer body; not the live HTTPS wrapper or real IdP login",
    "STANDARD only, no privileged helper, interactive sudo, machine reboot or physical device",
    "scoped user uninstall and re-enroll; not complete root helper cleanup",
    "hosted runner has preinstalled tools; clean-image prerequisites tested separately",
]


def architecture(raw: str) -> str:
    return {"aarch64": "arm64", "arm64": "arm64", "x86_64": "x86_64"}.get(raw, raw)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate(run: dict, version: str, arch: str) -> dict[str, bool]:
    checks = {name: run.get(name) is True for name in REQUIRED}
    checks["linux_version_and_arch_match"] = (
        run.get("status") == "PASS"
        and run.get("platform") == "linux"
        and architecture(str(run.get("architecture"))) == arch
        and run.get("agent_version") == version
    )
    return checks


def observed() -> dict:
    os_release = platform.freedesktop_os_release()
    return {
        "os": os_release.get("ID"),
        "version": os_release.get("VERSION_ID"),
        "architecture": architecture(platform.machine().lower()),
        "kernel": platform.release(),
        "runner_image": os.getenv("ImageVersion"),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("record", "minimum"))
    mode = parser.parse_args().mode
    target = Path(os.environ["RUNNER_TEMP"]) / "onboarding-evidence.json"
    version = (ROOT / "VERSION").read_text().strip()
    os_info = observed()
    result = {
        "schema_version": 1,
        "source_commit": os.environ["GITHUB_SHA"],
        "agent_version": version,
        "runner": os.environ["LAB_RUNNER"],
        "observed": os_info,
        "permission_profile": "STANDARD",
        "installer_sha256": sha(ROOT / "install/linux.sh"),
        "uninstaller_sha256": sha(ROOT / "install/uninstall-linux.sh"),
        "status": "FAIL",
        "checks": {},
        "limits": LIMITS,
    }
    try:
        assert re.fullmatch(r"[a-f0-9]{40}", result["source_commit"])
        assert os_info["os"] == "ubuntu"
        assert os_info["version"] == os.environ["LAB_OS"]
        assert os_info["architecture"] == os.environ["LAB_ARCH"]
        assert os.getuid() != 0
        if mode == "minimum":
            assert os_info["version"] == "22.04"
            with tempfile.TemporaryDirectory(prefix="cc-minimum-") as home:
                h = Path(home)
                env = {
                    "HOME": home,
                    "XDG_CONFIG_HOME": str(h / ".config"),
                    "XDG_DATA_HOME": str(h / ".local/share"),
                    "PATH": os.environ["PATH"],
                    "LC_ALL": "C",
                    # Only a dummy public key. Installer must reject before download.
                    "COMMANDCORE_RELEASE_PUBLIC_KEY_B64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                }
                proc = subprocess.run(
                    [
                        "sh",
                        str(ROOT / "install/linux.sh"),
                        "--server",
                        "http://127.0.0.1:1",
                        "--test-loopback",
                        "--no-service",
                        "--no-enroll",
                        "--no-full-control-preparation",
                    ],
                    env=env,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                assert proc.returncode != 0
                assert "glibc 2.36 or newer" in proc.stderr, proc.stderr
                assert not (h / ".config").exists()
                assert not (h / ".local").exists()
            result["checks"] = {"minimum_rejected_without_local_changes": True}
            result["status"] = "UNSUPPORTED"
        else:
            assert os.environ["LAB_STATUS"] == "success"
            report = json.loads((target.parent / "onboarding.json").read_text())
            checks = validate(report, version, os_info["architecture"])
            result["checks"] = checks
            assert all(checks.values()), checks
            result["candidate_sha256"] = sha(
                Path(os.environ["COMMANDCORE_ENROLLMENT_AGENT_BIN"])
            )
            result["status"] = "PASS"
    except (
        AssertionError,
        OSError,
        ValueError,
        KeyError,
        subprocess.TimeoutExpired,
    ) as e:
        result["reason"] = str(e)[:1000] or "acceptance assertion failed"
    finally:
        target.write_text(json.dumps(result, indent=2) + "\n")
        summary = os.getenv("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a", encoding="utf-8") as f:
                f.write(f"### Signed Linux onboarding: {result['status']}\n\n")
                f.write(
                    f"{result['runner']} | Agent {version} | {result['source_commit']}\n\n"
                )
                f.write(
                    "\n".join(f"- {k}: {v}" for k, v in result["checks"].items()) + "\n"
                )
    print(json.dumps(result, indent=2))
    return 0 if result["status"] in {"PASS", "UNSUPPORTED"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
