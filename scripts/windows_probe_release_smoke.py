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
                "-ConfirmDisposableRunner",
            ],
            check=True,
            timeout=420,
        )


if __name__ == "__main__":
    main()
