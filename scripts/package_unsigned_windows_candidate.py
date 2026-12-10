"""Package a source-pinned unsigned Windows x64 Agent review candidate.

No signing key, publication, enrollment or privileged helper. The workflow
attests the exact reviewed binary separately after the disposable CI tests.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
from pathlib import Path

from verify_windows_helper_probe_release import checked_bytes
from verify_native_agent_release import _unique_keys

BINARY = "commandcore-agent-windows-x86_64.exe"
METADATA = "UNSIGNED_BUILD_METADATA.json"
SOURCE = "SOURCE_COMMIT.txt"
CHECKSUMS = "SHA256SUMS.txt"
MAX_BINARY = 134_217_728


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pe_x64(raw: bytes) -> None:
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
        raise ValueError("not a Windows x64 PE32+ executable")


def expected(raw: bytes, source: str, version: str, lock: Path) -> dict:
    if not re.fullmatch(r"[a-f0-9]{40}", source) or not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc[0-9]+)?", version
    ):
        raise ValueError("invalid reviewed source or version")
    pe_x64(raw)
    return {
        "schema_version": 1,
        "kind": "commandcore-unsigned-native-windows-agent-review-candidate",
        "release_status": "UNSIGNED_NOT_APPROVED",
        "source_commit": source,
        "package_version": version,
        "platform": "windows",
        "architecture": "x86_64",
        "filename": BINARY,
        "size": len(raw),
        "sha256": digest(raw),
        "cargo_lock_sha256": digest(checked_bytes(lock, 10 * 1024 * 1024)),
        "features": [
            "windows-helper-ipc-experimental",
            "windows-helper-service-candidate",
        ],
        "signatures": "NONE",
        "device_lifecycle": "INTERACTIVE_VM_NOT_VERIFIED",
        "permission_ceiling": "FULL_CONTROL",
    }


def checksums(files: dict[str, bytes]) -> bytes:
    return "".join(f"{digest(raw)}  {name}\n" for name, raw in files.items()).encode(
        "ascii"
    )


def prepare(
    binary: Path, directory: Path, source: str, version: str, lock: Path
) -> None:
    if binary.name != "commandcore-agent-rust.exe":
        raise ValueError("unexpected native build filename")
    raw = checked_bytes(binary, MAX_BINARY)
    data = expected(raw, source, version, lock)
    if directory.exists() or directory.is_symlink():
        raise FileExistsError("refuse existing candidate directory")
    directory.mkdir(parents=True)
    files = {
        BINARY: raw,
        METADATA: (json.dumps(data, sort_keys=True, indent=2) + "\n").encode("utf-8"),
        SOURCE: (source + "\n").encode("ascii"),
    }
    for name, content in files.items():
        (directory / name).write_bytes(content)
    (directory / CHECKSUMS).write_bytes(checksums(files))


def verify(directory: Path, source: str, version: str, lock: Path) -> None:
    info = directory.lstat()
    if (
        directory.is_symlink()
        or getattr(info, "st_file_attributes", 0) & 0x400
        or not directory.is_dir()
        or {p.name for p in directory.iterdir()}
        != {BINARY, METADATA, SOURCE, CHECKSUMS}
    ):
        raise ValueError("unexpected candidate directory or inventory")
    files = {
        BINARY: checked_bytes(directory / BINARY, MAX_BINARY),
        METADATA: checked_bytes(directory / METADATA, 8192),
        SOURCE: checked_bytes(directory / SOURCE, 128),
    }
    metadata = json.loads(files[METADATA], object_pairs_hook=_unique_keys)
    wanted = expected(files[BINARY], source, version, lock)
    if (
        json.dumps(metadata, sort_keys=True, allow_nan=False)
        != json.dumps(wanted, sort_keys=True, allow_nan=False)
        or files[SOURCE] != (source + "\n").encode("ascii")
        or checked_bytes(directory / CHECKSUMS, 1024) != checksums(files)
    ):
        raise ValueError("candidate identity or integrity mismatch")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "verify"))
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--cargo-lock", type=Path, required=True)
    args = parser.parse_args()
    if args.action == "prepare":
        if args.binary is None:
            parser.error("prepare requires --binary")
        prepare(
            args.binary, args.output, args.source_sha, args.version, args.cargo_lock
        )
    verify(args.output, args.source_sha, args.version, args.cargo_lock)
    print("WINDOWS_UNSIGNED_CANDIDATE=INTEGRITY_VERIFIED")
    print(
        "RELEASE_SIGNATURE=NONE; INTERACTIVE_VM_ACCEPTANCE=NOT_VERIFIED; PUBLICATION=NOT_PERFORMED"
    )


if __name__ == "__main__":
    main()
