"""Prepare a verified Windows Standard feed for isolated acceptance only.

Never signs, publishes, creates acceptance evidence or enables Full Control.
Use a separately approved release key and independently verified CI provenance.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from package_installers import package
from package_unsigned_windows_candidate import BINARY, MAX_BINARY
from prepare_windows_release_review import prepare
from verify_native_agent_release import _unique_keys
from verify_windows_helper_probe_release import checked_bytes, canonical


def stage(
    candidate: Path,
    source: str,
    version: str,
    lock: Path,
    origin: str,
    public_key: str,
    signed_manifest: Path,
    output: Path,
) -> dict:
    if output.exists() or output.is_symlink():
        raise FileExistsError("refuse existing acceptance feed")
    # Reconstruct the exact unsigned review manifest rather than trusting
    # arbitrary metadata merely because it carries a valid release signature.
    with tempfile.TemporaryDirectory(prefix="cc-windows-review-") as temp:
        temp = Path(temp)
        expected = prepare(
            candidate, source, version, lock, origin, public_key, temp / "review.json"
        )
        raw = checked_bytes(signed_manifest, 1_048_576)
        manifest = json.loads(raw, object_pairs_hook=_unique_keys)
        if not isinstance(manifest, dict):
            raise ValueError("invalid signed manifest")
        signature = base64.b64decode(manifest.pop("signature"), validate=True)
        if len(signature) != 64:
            raise ValueError("invalid signature length")
        key = base64.b64decode(public_key, validate=True)
        Ed25519PublicKey.from_public_bytes(key).verify(signature, canonical(manifest))
        if canonical(manifest) != canonical(expected):
            raise ValueError("signed manifest differs from reviewed Windows candidate")
        binary = checked_bytes(candidate / BINARY, MAX_BINARY)
        item = expected["artifacts"][0]
        if (
            len(binary) != item["size"]
            or hashlib.sha256(binary).hexdigest() != item["sha256"]
        ):
            raise ValueError("candidate changed during review")
        # Package the verified bytes, not a second read of the external file.
        reviewed = temp / "manifest.json"
        reviewed.write_bytes(raw)
        package(
            reviewed,
            public_key,
            temp / "packaged",
            f"{origin}/releases/windows-agent/{version}/manifest.json",
        )
        installer = checked_bytes(temp / "packaged/windows.ps1", 65536)
        # No acceptance record or readiness config is emitted by this tool.
        # Therefore copying the output alone cannot open the ready endpoint.
        receipt = {
            "schema_version": 1,
            "status": "SIGNED_NOT_ACCEPTED",
            "platform": "windows",
            "architecture": "x86_64",
            "permission_ceiling": "STANDARD",
            "version": version,
            "source_commit_sha": source,
            "server_url": origin,
            "agent_public_key_b64": public_key,
            "manifest_sha256": hashlib.sha256(raw).hexdigest(),
            "installer_sha256": hashlib.sha256(installer).hexdigest(),
            "artifact_sha256": item["sha256"],
            "interactive_vm_acceptance": "NOT_VERIFIED",
            "publication": "NOT_PERFORMED",
        }
        output.mkdir(parents=False)
        release = output / "windows" / version
        release.mkdir(parents=True)
        (release / BINARY).write_bytes(binary)
        (release / "manifest.json").write_bytes(raw)
        (output / "windows.ps1").write_bytes(installer)
        (output / "WINDOWS_SIGNED_REVIEW_RECEIPT.json").write_bytes(
            canonical(receipt) + b"\n"
        )
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--cargo-lock", type=Path, required=True)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--public-key", required=True)
    parser.add_argument("--signed-manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    stage(
        args.candidate,
        args.source_sha,
        args.version,
        args.cargo_lock,
        args.origin,
        args.public_key,
        args.signed_manifest,
        args.output,
    )
    print("WINDOWS_SIGNED_REVIEW=VERIFIED_NOT_ACCEPTED")
    print("INTERACTIVE_VM_ACCEPTANCE=NOT_VERIFIED; PUBLICATION=NOT_PERFORMED")


if __name__ == "__main__":
    main()
