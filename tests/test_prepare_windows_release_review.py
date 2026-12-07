"""Offline signing-review draft generation; no real signing key or publication."""

import base64
import hashlib
import json

import pytest

from test_package_unsigned_windows_candidate import SHA, VERSION, candidate, fixture
from prepare_windows_release_review import prepare

PUBLIC = base64.b64encode(b"p" * 32).decode()
ORIGIN = "https://public.example"


@pytest.fixture
def bundle(tmp_path):
    binary = tmp_path / "commandcore-agent-rust.exe"
    binary.write_bytes(fixture())
    lock = tmp_path / "Cargo.lock"
    lock.write_text("lock fixture")
    out = tmp_path / "candidate"
    candidate.prepare(binary, out, SHA, VERSION, lock)
    return out, lock


def test_draft_matches_exact_reviewed_candidate(bundle, tmp_path):
    directory, lock = bundle
    output = tmp_path / "unsigned.json"
    result = prepare(directory, SHA, VERSION, lock, ORIGIN, PUBLIC, output)
    assert json.loads(output.read_bytes()) == result
    assert "signature" not in result
    assert result["source_commit_sha"] == SHA
    assert result["signing_key_id"] == hashlib.sha256(b"p" * 32).hexdigest()[:16]
    artifact = result["artifacts"][0]
    assert (
        artifact["url"]
        == f"{ORIGIN}/releases/windows-agent/{VERSION}/{candidate.BINARY}"
    )
    assert (
        artifact["sha256"]
        == hashlib.sha256((directory / candidate.BINARY).read_bytes()).hexdigest()
    )
    assert artifact["platform"] == "windows"


@pytest.mark.parametrize(
    "origin",
    [
        "http://public.example",
        "https://public.example/path",
        "https://user@public.example",
        "https://public.example?x=1",
        "https://public.example/",
    ],
)
def test_noncanonical_origin_rejected(bundle, tmp_path, origin):
    directory, lock = bundle
    output = tmp_path / "unsigned.json"
    with pytest.raises(ValueError):
        prepare(directory, SHA, VERSION, lock, origin, PUBLIC, output)
    assert not output.exists()


def test_wrong_source_or_key_refused(bundle, tmp_path):
    directory, lock = bundle
    output = tmp_path / "unsigned.json"
    with pytest.raises(ValueError):
        prepare(directory, "b" * 40, VERSION, lock, ORIGIN, PUBLIC, output)
    with pytest.raises(ValueError):
        prepare(directory, SHA, VERSION, lock, ORIGIN, "invalid", output)
    assert not output.exists()


def test_existing_manifest_never_overwritten(bundle, tmp_path):
    directory, lock = bundle
    output = tmp_path / "signed.json"
    output.write_text("existing reviewed bytes")
    with pytest.raises(FileExistsError):
        prepare(directory, SHA, VERSION, lock, ORIGIN, PUBLIC, output)
    assert output.read_text() == "existing reviewed bytes"
