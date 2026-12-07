"""Review and sign a Windows native Agent using existing isolated DPAPI custody.

Offline operator console only. No new key, secret export, installation, public
feed modification, or interactive-VM acceptance. Verify CI provenance first.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import tempfile
from pathlib import Path

from prepare_windows_release_review import prepare
from sign_helper_release_windows import trusted_key
from sign_release_windows import sign
from stage_windows_signed_review import stage
from verify_windows_helper_probe_release import canonical


def approve(manifest: dict, fingerprint: str) -> None:
    if os.name != "nt" or not sys.stdin.isatty() or not sys.stdout.isatty():
        raise PermissionError("isolated Windows operator console required")
    digest = hashlib.sha256(canonical(manifest)).hexdigest()
    item = manifest["artifacts"][0]
    print("Windows x64 native Agent, STANDARD only; no privileged helper.")
    print("Source:", manifest["source_commit_sha"])
    print("Version:", manifest["version"])
    print("Artifact SHA256:", item["sha256"])
    print("Artifact URL:", item["url"])
    print("Public key SHA256:", fingerprint)
    print("Manifest SHA256:", digest)
    challenge = "SIGN WINDOWS AGENT " + digest
    if (
        input(
            "Verify CI provenance independently. Type " + challenge + " to authorize: "
        )
        != challenge
    ):
        raise PermissionError("offline signer authorization declined")


def sign_reviewed(
    *,
    vault: Path,
    trusted_public_key_sha256: str,
    candidate: Path,
    source_sha: str,
    version: str,
    cargo_lock: Path,
    origin: str,
    output: Path,
) -> dict:
    if output.exists() or output.is_symlink():
        raise FileExistsError("refuse existing signed output")
    if output.parent.is_symlink() or not output.parent.is_dir():
        raise ValueError("unsafe output parent")
    public = trusted_key(vault, trusted_public_key_sha256)
    with tempfile.TemporaryDirectory(
        prefix=".cc-windows-sign-", dir=output.parent
    ) as directory:
        temp = Path(directory)
        draft = temp / "unsigned.json"
        manifest = prepare(
            candidate, source_sha, version, cargo_lock, origin, public, draft
        )
        approve(manifest, trusted_public_key_sha256)
        # Check the reviewed bytes again after the human confirmation and before
        # opening the vault. Never sign a different manifest or candidate.
        verified_draft = temp / "verified.json"
        current = prepare(
            candidate, source_sha, version, cargo_lock, origin, public, verified_draft
        )
        if canonical(current) != canonical(manifest):
            raise ValueError("candidate changed during approval")
        verified_draft.write_bytes(canonical(manifest))
        signed = temp / "signed.json"
        sign(vault, verified_draft, signed)
        receipt = stage(
            candidate,
            source_sha,
            version,
            cargo_lock,
            origin,
            public,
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
    parser.add_argument(
        "--vault",
        type=Path,
        default=Path(os.getenv("LOCALAPPDATA", ".")) / "CommandCore/Signing",
    )
    parser.add_argument("--trusted-public-key-sha256", required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--cargo-lock", type=Path, required=True)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("isolated Windows operator workstation required")
    receipt = sign_reviewed(**vars(args))
    print("WINDOWS_AGENT=SIGNED_NOT_ACCEPTED")
    print("Manifest SHA256:", receipt["manifest_sha256"])
    print("Interactive VM acceptance and publication not performed.")


if __name__ == "__main__":
    main()
