"""Disposable CI only: verify a signed real probe fixture before SCM testing."""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from verify_windows_helper_probe_release import (
    FILENAME,
    MANIFEST,
    canonical,
    prepare_manifest,
    verify,
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, required=True)
    args = parser.parse_args()
    if (
        os.name != "nt"
        or os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("RUNNER_OS") != "Windows"
    ):
        raise PermissionError("disposable Windows CI required")
    source = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], text=True, timeout=10
    ).strip()
    import tomllib

    root = Path(__file__).resolve().parents[1]
    version = tomllib.loads(
        (root / "agent/rust/Cargo.toml").read_text(encoding="utf-8")
    )["package"]["version"]
    # Ephemeral CI key only, never the operator vault or release signing key.
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    with tempfile.TemporaryDirectory(prefix="cc-signed-probe-") as temp:
        stage = Path(temp)
        artifact = stage / FILENAME
        shutil.copyfile(args.executable, artifact)
        body = prepare_manifest(artifact, version, source)
        body["signature"] = base64.b64encode(key.sign(canonical(body))).decode()
        (stage / MANIFEST).write_bytes(canonical(body))
        checked = verify(
            stage,
            base64.b64encode(public).decode(),
            hashlib.sha256(public).hexdigest(),
            version,
            source,
        )
        print(
            "PASS: actual compiled Windows probe fixture signed and verified with ephemeral CI key",
            flush=True,
        )
        # A separate ephemeral owner key signs only the fixed acceptance vector.
        # No private owner key is copied into the SCM fixture.
        owner_key = Ed25519PrivateKey.generate()
        job = {
            "version": 1,
            "device_id": "fixture-device",
            "audience": "fixture-controller",
            "execution_id": "fixture-read-once",
            "nonce": os.urandom(32).hex(),
            "issued_at": 1000,
            "expires_at": 1060,
            "profile": "FULL_CONTROL",
            "tool": "fs.read",
            "arguments": {"path": "job-fixture.txt"},
        }
        payload = canonical(job)
        request = {
            "action": "execute",
            "permission_profile": "FULL_CONTROL",
            "execution_id": job["execution_id"],
            "tool": job["tool"],
            "arguments": job["arguments"],
            "owner_job": {
                "payload_b64": base64.b64encode(payload).decode(),
                "signature_b64": base64.b64encode(
                    owner_key.sign(b"commandcore-owner-job-v1\0" + payload)
                ).decode(),
            },
        }
        owner_public = stage / "owner-job-public.bin"
        owner_request = stage / "owner-job-request.json"
        owner_public.write_bytes(
            owner_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        owner_request.write_bytes(canonical(request))
        subprocess.run(
            [
                "pwsh",
                "-NoProfile",
                "-NonInteractive",
                "-File",
                str(root / "scripts/windows_probe_service_smoke.ps1"),
                "-Executable",
                str(artifact),
                "-VerifiedSha256",
                checked["sha256"],
                "-OwnerJobPublicKeyFile",
                str(owner_public),
                "-OwnerJobRequestFile",
                str(owner_request),
                "-ConfirmDisposableRunner",
            ],
            check=True,
            timeout=420,
        )


if __name__ == "__main__":
    main()
