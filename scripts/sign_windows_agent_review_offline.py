"""Sign a reviewed Windows STANDARD Agent with an existing offline PEM vault.

Run only as the non-enrolled, local release-signer account on an isolated
Linux signing workstation. No key creation, export, network, device control,
publication or interactive Windows acceptance. Verify CI provenance first.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import re
import sys
import tempfile
from pathlib import Path

from prepare_windows_release_review import prepare
from sign_helper_release_offline import load_private_key
from stage_windows_signed_review import stage
from verify_windows_helper_probe_release import canonical


def approve(manifest: dict, fingerprint: str) -> None:
    if (
        os.name != "posix"
        or os.geteuid() == 0
        or not sys.stdin.isatty()
        or not sys.stdout.isatty()
    ):
        raise PermissionError("isolated non-root operator console required")
    digest = hashlib.sha256(canonical(manifest)).hexdigest()
    print("Windows x64 native Agent: STANDARD only, no privileged helper")
    print("Source:", manifest["source_commit_sha"])
    print("Version:", manifest["version"])
    print("Artifact SHA256:", manifest["artifacts"][0]["sha256"])
    print("Artifact URL:", manifest["artifacts"][0]["url"])
    print("Trusted public-key SHA256:", fingerprint)
    print("Manifest SHA256:", digest)
    challenge = "SIGN WINDOWS AGENT " + digest
    if (
        input(
            "Verify independent build provenance. Type " + challenge + " to authorize: "
        )
        != challenge
    ):
        raise PermissionError("offline signer authorization declined")


def sign_reviewed(
    *,
    private_key: Path,
    public_key: str,
    trusted_public_key_sha256: str,
    candidate: Path,
    source_sha: str,
    version: str,
    cargo_lock: Path,
    origin: str,
    output: Path,
) -> dict:
    if os.name != "posix":
        raise PermissionError("offline Linux signing workstation required")
    raw = base64.b64decode(public_key, validate=True)
    if (
        len(raw) != 32
        or not re.fullmatch(r"[0-9a-f]{64}", trusted_public_key_sha256)
        or hashlib.sha256(raw).hexdigest() != trusted_public_key_sha256
    ):
        raise ValueError("independent release public-key fingerprint mismatch")
    if output.exists() or output.is_symlink():
        raise FileExistsError("refuse existing signed output")
    if output.parent.is_symlink() or not output.parent.is_dir():
        raise ValueError("unsafe output parent")
    with tempfile.TemporaryDirectory(
        prefix=".cc-offline-native-", dir=output.parent
    ) as directory:
        temp = Path(directory)
        manifest = prepare(
            candidate,
            source_sha,
            version,
            cargo_lock,
            origin,
            public_key,
            temp / "review.json",
        )
        approve(manifest, trusted_public_key_sha256)
        current = prepare(
            candidate,
            source_sha,
            version,
            cargo_lock,
            origin,
            public_key,
            temp / "rechecked.json",
        )
        if canonical(current) != canonical(manifest):
            raise ValueError("candidate changed during approval")
        # Existing PEM custody policy, only read after explicit local consent.
        key = load_private_key(private_key)
        if key.public_key().public_bytes_raw() != raw:
            raise ValueError("existing private key does not match trusted release key")
        record = dict(manifest)
        record["signature"] = base64.b64encode(key.sign(canonical(manifest))).decode()
        signed = temp / "signed.json"
        signed.write_bytes(canonical(record))
        receipt = stage(
            candidate,
            source_sha,
            version,
            cargo_lock,
            origin,
            public_key,
            signed,
            temp / "feed",
        )
        if receipt["artifact_sha256"] != manifest["artifacts"][0]["sha256"]:
            raise ValueError("signed artifact changed")
        if output.exists() or output.is_symlink():
            raise FileExistsError("refuse existing signed output")
        (temp / "feed").rename(output)
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private-key", required=True, type=Path)
    parser.add_argument("--public-key", required=True)
    parser.add_argument("--trusted-public-key-sha256", required=True)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--cargo-lock", required=True, type=Path)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if os.name != "posix" or os.geteuid() == 0:
        parser.error("existing non-root offline signer account required")
    receipt = sign_reviewed(**vars(args))
    print("WINDOWS_AGENT=SIGNED_NOT_ACCEPTED")
    print("Manifest SHA256:", receipt["manifest_sha256"])
    print("Interactive acceptance and publication not performed.")


if __name__ == "__main__":
    main()
