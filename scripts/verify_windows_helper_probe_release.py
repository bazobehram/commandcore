"""Offline verification for the experimental Windows helper probe fixture.

This distinct artifact kind is deliberately ineligible for the production Agent
or privileged-helper installers. No execution, installation or key custody.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from verify_native_agent_release import _read_regular, _unique_keys

FILENAME = "windows_helper_probe_service.exe"
MANIFEST = "manifest.signed.json"
MAX_BINARY = 134_217_728
MAX_MANIFEST = 1_048_576


def canonical(data: dict) -> bytes:
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def checked_bytes(path: Path, limit: int) -> bytes:
    info = path.lstat()
    if path.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("linked or reparse-point candidate")
    return _read_regular(path, limit)


def prepare_manifest(binary: Path, version: str, source_commit: str) -> dict:
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc[0-9]+)?", version):
        raise ValueError("invalid reviewed version")
    if not re.fullmatch(r"[0-9a-f]{40}", source_commit):
        raise ValueError("exact reviewed source SHA required")
    if binary.name != FILENAME:
        raise ValueError("unexpected candidate filename")
    raw = checked_bytes(binary, MAX_BINARY)
    # Verify the basic PE32+ x64 target. This is a target sanity check, not
    # validation of executable behavior or an Authenticode certificate.
    if len(raw) < 64 or raw[:2] != b"MZ":
        raise ValueError("not a Windows executable")
    pe = struct.unpack_from("<I", raw, 0x3C)[0]
    if (
        pe < 64
        or pe + 26 > len(raw)
        or raw[pe : pe + 4] != b"PE\0\0"
        or struct.unpack_from("<H", raw, pe + 4)[0] != 0x8664
        or struct.unpack_from("<H", raw, pe + 20)[0] < 2
        or struct.unpack_from("<H", raw, pe + 24)[0] != 0x20B
    ):
        raise ValueError("not a Windows x64 PE32+ candidate")
    return {
        "schema_version": 1,
        "product": "commandcore-agent",
        "purpose": "experimental-windows-helper-probe-only",
        "version": version,
        "source_commit_sha": source_commit,
        "artifacts": [
            {
                "filename": FILENAME,
                "platform": "windows",
                "architecture": "x86_64",
                "kind": "windows-helper-probe-fixture",
                "size": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        ],
    }


def verify(
    directory: Path,
    public_key: str,
    trusted_public_key_sha256: str,
    version: str,
    source_commit: str,
) -> dict:
    info = directory.lstat()
    if (
        directory.is_symlink()
        or getattr(info, "st_file_attributes", 0) & 0x400
        or not directory.is_dir()
    ):
        raise ValueError("invalid candidate directory")
    if {entry.name for entry in directory.iterdir()} != {FILENAME, MANIFEST}:
        raise ValueError("unexpected candidate inventory")
    key = base64.b64decode(public_key, validate=True)
    if len(key) != 32 or hashlib.sha256(key).hexdigest() != trusted_public_key_sha256:
        raise ValueError("candidate public key fingerprint mismatch")
    manifest = json.loads(
        checked_bytes(directory / MANIFEST, MAX_MANIFEST),
        object_pairs_hook=_unique_keys,
    )
    if not isinstance(manifest, dict):
        raise ValueError("invalid manifest")
    signature = base64.b64decode(manifest.pop("signature"), validate=True)
    if len(signature) != 64:
        raise ValueError("invalid signature length")
    Ed25519PublicKey.from_public_bytes(key).verify(signature, canonical(manifest))
    expected = prepare_manifest(directory / FILENAME, version, source_commit)
    # Byte comparison avoids Python's bool/int equality and disallows extra
    # fields, product/kind substitutions and mismatched source/target metadata.
    if canonical(manifest) != canonical(expected):
        raise ValueError("signed candidate does not match reviewed artifact")
    return expected["artifacts"][0].copy()
