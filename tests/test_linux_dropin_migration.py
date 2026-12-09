"""Regression tests for Linux Python-to-Rust systemd drop-in migration."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "install" / "linux.sh"

LEGACY_DROPIN_CONTENT = (
    "[Service]\n"
    "ExecStart=\n"
    "ExecStart=/home/example/.local/share/commandcore-python-agent/current/commandcore-agent "
    "run --state /home/example/.config/commandcore/agent.json\n"
)


class LinuxDropinPreflightTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = INSTALLER.read_text()
        cls.dropin_check = source.split("<<'PY_DROPIN_CHECK'", 1)[1].split(
            "\nPY_DROPIN_CHECK", 1
        )[0]

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="cc-dropin-preflight-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.base.chmod(0o700)
        self.dropin_dir = self.base / "commandcore-agent.service.d"
        self.dropin_dir.mkdir(mode=0o700)
        self.install_root = self.base / "install"
        self.state_root = self.base / "state"

    def run_check(self):
        return subprocess.run(
            [
                "python3",
                "-c",
                self.dropin_check,
                str(self.dropin_dir),
                str(self.install_root),
                str(self.state_root),
            ],
            capture_output=True,
            text=True,
        )

    def test_accepts_legacy_python_dropin_and_unrelated_env_dropin(self):
        (self.dropin_dir / "30-signed-python-release.conf").write_text(
            LEGACY_DROPIN_CONTENT
        )
        (self.dropin_dir / "10-custom-env.conf").write_text(
            "[Service]\nEnvironment=FOO=bar\n"
        )
        res = self.run_check()
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_rejects_symlinked_legacy_dropin(self):
        real = self.base / "real.conf"
        real.write_text(LEGACY_DROPIN_CONTENT)
        (self.dropin_dir / "30-signed-python-release.conf").symlink_to(real)
        res = self.run_check()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("symlink", res.stderr.lower())

    def test_rejects_unrecognized_directive_in_legacy_dropin(self):
        (self.dropin_dir / "30-signed-python-release.conf").write_text(
            LEGACY_DROPIN_CONTENT + "Environment=UNEXPECTED=1\n"
        )
        res = self.run_check()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("unrecognized directive", res.stderr.lower())

    def test_rejects_conflicting_execstart_in_other_dropin(self):
        (self.dropin_dir / "40-foreign.conf").write_text(
            "[Service]\nExecStart=\nExecStart=/usr/local/bin/unrelated-agent\n"
        )
        res = self.run_check()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Conflicting systemd drop-in", res.stderr)


class LinuxDropinMigrationEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="cc-dropin-e2e-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.base.chmod(0o700)
        self.web = self.base / "web"
        self.web.mkdir(mode=0o755)

        class Quiet(http.server.SimpleHTTPRequestHandler):
            def __init__(handler_self, *args, **kwargs):
                super().__init__(*args, directory=str(self.web), **kwargs)

            def log_message(handler_self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.origin = f"http://127.0.0.1:{self.server.server_port}"

        self.key = Ed25519PrivateKey.generate()
        self.public_b64 = base64.b64encode(
            self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        ).decode()
        self.binary = b"#!/bin/sh\necho rust-agent-fixture\n"
        (self.web / "agent").write_bytes(self.binary)

    def write_manifest(self, version: str = "0.9.0-rc9"):
        import platform

        arch = "arm64" if platform.machine() in ("aarch64", "arm64") else "x86_64"
        data = {
            "schema_version": 1,
            "product": "commandcore-agent",
            "version": version,
            "artifacts": [
                {
                    "platform": "linux",
                    "architecture": arch,
                    "kind": "executable",
                    "url": f"{self.origin}/agent",
                    "sha256": hashlib.sha256(self.binary).hexdigest(),
                    "size": len(self.binary),
                }
            ],
        }
        canonical = json.dumps(
            data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        data["signature"] = base64.b64encode(self.key.sign(canonical)).decode()
        (self.web / "manifest.json").write_text(json.dumps(data))

    def make_fixture_bin(self, home: Path, *, fail_health: bool = False) -> Path:
        fbin = self.base / f"fbin-{home.name}"
        fbin.mkdir(mode=0o755)
        loginctl = fbin / "loginctl"
        loginctl.write_text('#!/bin/sh\nprintf "yes\\n"\n')
        loginctl.chmod(0o755)
        # Simulated systemctl fails with 203 if 30-signed-python-release.conf still
        # exists at restart time, mirroring systemd status=203/EXEC on real Linux hosts.
        systemctl = fbin / "systemctl"
        health_write = (
            ""
            if fail_health
            else f"""python3 -c 'import json,time,pathlib; pathlib.Path("{home}/.config/commandcore/health.json").write_text(json.dumps({{"connected":True,"version":"0.9.0-rc9","observed_at_unix":time.time()+5}}))'"""
        )
        systemctl.write_text(
            "#!/bin/sh\n"
            'case "$*" in\n'
            "  *restart*)\n"
            f'    if [ -e "{home}/.config/systemd/user/commandcore-agent.service.d/30-signed-python-release.conf" ]; then\n'
            '      echo "Simulated 203/EXEC: legacy drop-in still present" >&2\n'
            "      exit 203\n"
            "    fi\n"
            f"    {health_write}\n"
            "    exit 0\n"
            "    ;;\n"
            "  *is-active*) exit 1 ;;\n"
            "  *) exit 0 ;;\n"
            "esac\n"
        )
        systemctl.chmod(0o755)
        return fbin

    def test_migrates_legacy_dropin_preserves_identity_and_custom_dropin(self):
        self.write_manifest("0.9.0-rc9")
        home = self.base / "home-migrate"
        home.mkdir(mode=0o700)
        cfg = home / ".config"
        cfg.mkdir(mode=0o700)
        state = cfg / "commandcore"
        state.mkdir(mode=0o700)
        identity = state / "agent.json"
        identity.write_text('{"device_id":"preserved-device-id"}\n')
        identity.chmod(0o600)
        unit_dir = cfg / "systemd" / "user"
        dropin_dir = unit_dir / "commandcore-agent.service.d"
        dropin_dir.mkdir(parents=True)
        legacy = dropin_dir / "30-signed-python-release.conf"
        legacy.write_text(LEGACY_DROPIN_CONTENT)
        custom = dropin_dir / "10-custom-env.conf"
        custom.write_text("[Service]\nEnvironment=CUSTOM_KEEP=1\n")
        (unit_dir / "commandcore-agent.service").write_text(
            "# Managed by CommandCore\n[Service]\nExecStart=/old\n"
        )

        fbin = self.make_fixture_bin(home)
        env = {
            **os.environ,
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(cfg),
            "XDG_DATA_HOME": str(home / ".local" / "share"),
            "COMMANDCORE_RELEASE_PUBLIC_KEY_B64": self.public_b64,
            "PATH": f"{fbin}:{os.environ['PATH']}",
        }
        res = subprocess.run(
            [
                "sh",
                str(INSTALLER),
                "--manifest",
                f"{self.origin}/manifest.json",
                "--test-loopback",
                "--no-enroll",
                "--no-full-control-preparation",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
        trust_file = state / "update-trust.json"
        self.assertTrue(trust_file.is_file())
        self.assertEqual(trust_file.stat().st_mode & 0o777, 0o600)
        trust_doc = json.loads(trust_file.read_text())
        self.assertEqual(trust_doc["update_public_key_b64"], self.public_b64)
        self.assertIn(
            "https://commandcore.example.com", trust_doc["update_manifest_origins"]
        )
        self.assertIn(
            "Migrated legacy systemd drop-in 30-signed-python-release.conf", res.stdout
        )
        self.assertFalse(legacy.exists())
        self.assertTrue(custom.exists())
        self.assertEqual(custom.read_text(), "[Service]\nEnvironment=CUSTOM_KEEP=1\n")
        self.assertEqual(identity.read_text(), '{"device_id":"preserved-device-id"}\n')
        backups = list(
            (home / ".local/share/commandcore-agent/migrated-dropins").glob(
                "30-signed-python-release.conf.*"
            )
        )
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(), LEGACY_DROPIN_CONTENT)
        self.assertEqual(stat.S_IMODE(backups[0].stat().st_mode), 0o600)

    def test_failed_daemon_reload_rolls_back_migrated_dropin(self):
        self.write_manifest("0.9.0-rc9")
        home = self.base / "home-rollback"
        home.mkdir(mode=0o700)
        cfg = home / ".config"
        cfg.mkdir(mode=0o700)
        state = cfg / "commandcore"
        state.mkdir(mode=0o700)
        identity = state / "agent.json"
        identity.write_text('{"device_id":"rollback-id"}\n')
        identity.chmod(0o600)
        unit_dir = cfg / "systemd" / "user"
        dropin_dir = unit_dir / "commandcore-agent.service.d"
        dropin_dir.mkdir(parents=True)
        legacy = dropin_dir / "30-signed-python-release.conf"
        legacy.write_text(LEGACY_DROPIN_CONTENT)

        fbin = self.base / "fbin-fail-reload"
        fbin.mkdir(mode=0o755)
        (fbin / "loginctl").write_text('#!/bin/sh\nprintf "yes\\n"\n')
        (fbin / "loginctl").chmod(0o755)
        (fbin / "systemctl").write_text(
            '#!/bin/sh\ncase "$*" in *daemon-reload*) exit 1;; *) exit 0;; esac\n'
        )
        (fbin / "systemctl").chmod(0o755)

        env = {
            **os.environ,
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(cfg),
            "XDG_DATA_HOME": str(home / ".local" / "share"),
            "COMMANDCORE_RELEASE_PUBLIC_KEY_B64": self.public_b64,
            "PATH": f"{fbin}:{os.environ['PATH']}",
        }
        res = subprocess.run(
            [
                "sh",
                str(INSTALLER),
                "--manifest",
                f"{self.origin}/manifest.json",
                "--test-loopback",
                "--no-enroll",
                "--no-full-control-preparation",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertTrue(legacy.exists(), "legacy drop-in must be restored on failure")
        self.assertEqual(legacy.read_text(), LEGACY_DROPIN_CONTENT)
        self.assertEqual(identity.read_text(), '{"device_id":"rollback-id"}\n')


if __name__ == "__main__":
    unittest.main()
