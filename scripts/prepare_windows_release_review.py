"""Prepare an offline Windows signing review draft, never sign or publish.

Independently verify GitHub provenance before running this tool. The supplied
public key must come from the existing trusted release-key custody process.
Interactive VM acceptance remains a separate requirement.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

from package_unsigned_windows_candidate import BINARY, MAX_BINARY, verify
from verify_windows_helper_probe_release import checked_bytes


def prepare(
    candidate: Path,
    source: str,
    version: str,
    lock: Path,
    origin: str,
    public_key: str,
    output: Path,
) -> dict:
    parsed = urlsplit(origin)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
        or parsed.path
        or parsed.query
        or parsed.fragment
        or any(ord(c) <= 32 or ord(c) == 127 for c in origin)
        or origin != f"https://{parsed.hostname}"
    ):
        raise ValueError("canonical HTTPS production origin required")
    public = base64.b64decode(public_key, validate=True)
    if len(public) != 32:
        raise ValueError("invalid release public key")
    verify(candidate, source, version, lock)
    raw = checked_bytes(candidate / BINARY, MAX_BINARY)
    manifest = {
        "schema_version": 1,
        "product": "commandcore-agent",
        "version": version,
        "source_commit_sha": source,
        "signing_key_id": hashlib.sha256(public).hexdigest()[:16],
        "artifacts": [
            {
                "platform": "windows",
                "architecture": "x86_64",
                "kind": "executable",
                "implementation": "rust",
                "filename": BINARY,
                "url": f"{origin}/releases/windows-agent/{version}/{BINARY}",
                "size": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        ],
    }
    # Refuse overwrite, including an existing symlink or prior signed manifest.
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(manifest, sort_keys=True, indent=2) + "\n")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--cargo-lock", type=Path, required=True)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--public-key", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    prepare(
        args.candidate,
        args.source_sha,
        args.version,
        args.cargo_lock,
        args.origin,
        args.public_key,
        args.output,
    )
    print("WINDOWS_RELEASE_MANIFEST=UNSIGNED_REVIEW_DRAFT")
    print(
        "SIGNATURE=NONE; INTERACTIVE_VM_ACCEPTANCE=NOT_VERIFIED; PUBLICATION=NOT_PERFORMED"
    )


if __name__ == "__main__":
    main()
