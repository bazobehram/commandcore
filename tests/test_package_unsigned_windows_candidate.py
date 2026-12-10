"""Offline coverage for the unsigned Windows native review candidate."""

import json
import struct
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import package_unsigned_windows_candidate as candidate

SHA = "a" * 40
VERSION = "0.9.0-rc8"


def fixture():
    data = bytearray(128)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 64)
    data[64:68] = b"PE\0\0"
    struct.pack_into("<H", data, 68, 0x8664)
    struct.pack_into("<H", data, 84, 2)
    struct.pack_into("<H", data, 88, 0x20B)
    return bytes(data)


@pytest.fixture
def bundle(tmp_path):
    binary = tmp_path / "commandcore-agent-rust.exe"
    binary.write_bytes(fixture())
    lock = tmp_path / "Cargo.lock"
    lock.write_text("lock fixture")
    out = tmp_path / "out"
    candidate.prepare(binary, out, SHA, VERSION, lock)
    return out, lock


def test_unsigned_review_bundle(bundle):
    out, lock = bundle
    candidate.verify(out, SHA, VERSION, lock)
    data = json.loads((out / candidate.METADATA).read_bytes())
    assert data["signatures"] == "NONE"
    assert data["release_status"] == "UNSIGNED_NOT_APPROVED"
    assert data["permission_ceiling"] == "FULL_CONTROL"
    assert data["features"] == [
        "windows-helper-ipc-experimental",
        "windows-helper-service-candidate",
    ]


@pytest.mark.parametrize(
    "file",
    [candidate.BINARY, candidate.METADATA, candidate.SOURCE, candidate.CHECKSUMS],
)
def test_tamper_rejected(bundle, file):
    out, lock = bundle
    path = out / file
    path.write_bytes(path.read_bytes() + b"x")
    with pytest.raises(ValueError):
        candidate.verify(out, SHA, VERSION, lock)


def test_wrong_source_or_lock_rejected(bundle):
    out, lock = bundle
    with pytest.raises(ValueError):
        candidate.verify(out, "b" * 40, VERSION, lock)
    lock.write_text("new lock")
    with pytest.raises(ValueError):
        candidate.verify(out, SHA, VERSION, lock)


def test_wrong_architecture_rejected():
    data = bytearray(fixture())
    struct.pack_into("<H", data, 68, 0xAA64)
    with pytest.raises(ValueError, match="x64"):
        candidate.pe_x64(data)


def test_extra_file_rejected(bundle):
    out, lock = bundle
    (out / "extra").write_text("unexpected")
    with pytest.raises(ValueError):
        candidate.verify(out, SHA, VERSION, lock)


def test_main_only_workflow_attests_before_upload():
    name = "unsigned-windows-native-candidate.yml"
    workflow = yaml.load(
        (ROOT / ".github/workflows" / name).read_text(), Loader=yaml.BaseLoader
    )
    assert set(workflow["on"]) == {"workflow_dispatch", "push"}
    assert workflow["on"]["push"]["branches"] == ["main"]
    assert workflow["permissions"] == {"contents": "read"}
    job = workflow["jobs"]["unsigned-windows-candidate"]
    assert job["if"] == "github.ref == 'refs/heads/main'"
    assert job["permissions"] == {
        "contents": "read",
        "attestations": "write",
        "id-token": "write",
    }
    steps = job["steps"]
    names = [s.get("name", s.get("uses", "")) for s in steps]
    assert names.index(
        "Real native signed-install, FULL_CONTROL helper and core enrollment acceptance"
    ) < names.index("Package and verify the exact tested unsigned Agent")
    assert names.index(
        "Attest exact native Windows binary and build metadata"
    ) < names.index("Verify native Windows build provenance")
    assert names.index("Verify native Windows build provenance") < next(
        i for i, n in enumerate(names) if n.startswith("actions/upload-artifact@")
    )
    build_run = steps[
        names.index(
            "Locked default Agent build (with Windows privileged helper & ACL trust)"
        )
    ]["run"]
    assert "--no-default-features" not in build_run
    assert "cargo build --release --locked --bin commandcore-agent-rust" in build_run
    assert (
        "--source-digest $env:GITHUB_SHA"
        in steps[names.index("Verify native Windows build provenance")]["run"]
    )
    assert "agent/rust/src/**" in workflow["on"]["push"]["paths"]
