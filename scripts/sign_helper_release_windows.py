"""Sign a reviewed Linux helper on an isolated Windows operator workstation.

Reuse the existing current-user DPAPI release vault; no key creation, export,
network access, device installation, or automated approval.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

from sign_helper_release_offline import load, prepare_manifest
from sign_release_windows import sign


def manifest_bytes(manifest: dict) -> bytes:
    return json.dumps(
        manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def trusted_key(vault: Path, fingerprint: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise ValueError("independently trusted public key fingerprint required")
    key_path = vault / "release-public-key.txt"
    seed_path = vault / "release-seed.dpapi"
    for path in (vault, key_path, seed_path):
        if path.is_symlink() or not path.exists():
            raise ValueError("existing local DPAPI vault required")
    key = key_path.read_text(encoding="ascii").strip()
    raw = base64.b64decode(key, validate=True)
    if len(raw) != 32 or hashlib.sha256(raw).hexdigest() != fingerprint:
        raise ValueError("release vault fingerprint mismatch")
    return key


def local_approval(manifest: dict, fingerprint: str) -> None:
    if os.name != "nt" or not sys.stdin.isatty() or not sys.stdout.isatty():
        raise PermissionError("local Windows operator console required")
    digest = hashlib.sha256(manifest_bytes(manifest)).hexdigest()
    print("Privileged helper release: root-level code on other devices.")
    print("Only sign reviewed artifacts on an isolated non-enrolled workstation.")
    print("Source:", manifest["source_commit_sha"])
    print("Version:", manifest["version"])
    print("Target:", manifest["artifacts"][0]["architecture"], manifest["python_minor"])
    print("Manifest SHA256:", digest)
    print("Trusted public key SHA256:", fingerprint)
    if input("Type SIGN HELPER RELEASE to authorize: ") != "SIGN HELPER RELEASE":
        raise PermissionError("offline signer authorization declined")


def sign_reviewed(
    *,
    vault: Path,
    trusted_public_key_sha256: str,
    bundle: Path,
    wheelhouse: Path,
    output: Path,
    version: str,
    architecture: str,
    python_minor: str,
    reviewed_source_commit: str,
) -> dict:
    key = trusted_key(vault, trusted_public_key_sha256)
    expected = prepare_manifest(
        bundle, wheelhouse, version, architecture, python_minor, reviewed_source_commit
    )
    if output.exists() or output.is_symlink():
        raise FileExistsError("signed output directory already exists")
    if output.parent.is_symlink() or not output.parent.is_dir():
        raise ValueError("unsafe signed output parent directory")
    with tempfile.TemporaryDirectory(
        prefix=".cc-helper-sign-", dir=output.parent
    ) as tmp:
        stage = Path(tmp) / "signed"
        stage.mkdir()
        wheels = stage / "wheels"
        wheels.mkdir()
        artifact = stage / bundle.name
        shutil.copyfile(bundle, artifact)
        for entry in expected["offline_wheelhouse"]["wheels"]:
            name = entry["name"]
            shutil.copyfile(wheelhouse / name, wheels / name)
        manifest = prepare_manifest(
            artifact,
            wheels,
            version,
            architecture,
            python_minor,
            reviewed_source_commit,
        )
        if manifest != expected:
            raise ValueError("candidate changed during staging")
        local_approval(manifest, trusted_public_key_sha256)
        unsigned = Path(tmp) / "manifest.unsigned.json"
        unsigned.write_bytes(manifest_bytes(manifest))
        signed = stage / "manifest.signed.json"
        sign(vault, unsigned, signed)
        actual = json.loads(signed.read_text(encoding="utf-8"))
        if {k: v for k, v in actual.items() if k != "signature"} != expected:
            raise ValueError("signed manifest changed")
        result = load("verify_signed_helper_wheelhouse").verify(
            signed, artifact, wheels, key, architecture
        )
        if result["version"] != version:
            raise ValueError("staged signed release verification failed")
        stage.rename(output)
    return {
        "signed": True,
        "version": version,
        "architecture": architecture,
        "python_minor": python_minor,
        "public_key_b64": key,
        "output": str(output),
        "device_installation": False,
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--vault",
        type=Path,
        default=Path(os.getenv("LOCALAPPDATA", ".")) / "CommandCore/Signing",
    )
    p.add_argument("--trusted-public-key-sha256", required=True)
    for name in ("bundle", "wheelhouse", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--architecture", choices=("x86_64", "arm64"), required=True)
    p.add_argument(
        "--python-minor", choices=("3.11", "3.12", "3.13", "3.14"), required=True
    )
    p.add_argument("--reviewed-source-commit", required=True)
    args = p.parse_args()
    if os.name != "nt":
        p.error("Windows operator workstation required")
    print(json.dumps(sign_reviewed(**vars(args)), sort_keys=True))


if __name__ == "__main__":
    main()
