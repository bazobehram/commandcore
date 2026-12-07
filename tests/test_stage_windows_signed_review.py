"""Signed handoff tests use only synthetic PE bytes and ephemeral test keys."""

import base64
import json

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from commandcore_server.distribution import install_distribution_routes
from fastapi import FastAPI
from fastapi.testclient import TestClient

from test_package_unsigned_windows_candidate import SHA, VERSION, candidate, fixture
from prepare_windows_release_review import prepare
from stage_windows_signed_review import stage
from verify_windows_helper_probe_release import canonical

ORIGIN = "https://public.example"


@pytest.fixture
def handoff(tmp_path):
    binary = tmp_path / "commandcore-agent-rust.exe"
    binary.write_bytes(fixture())
    lock = tmp_path / "Cargo.lock"
    lock.write_text("lock fixture")
    folder = tmp_path / "candidate"
    candidate.prepare(binary, folder, SHA, VERSION, lock)
    key = Ed25519PrivateKey.generate()
    public = base64.b64encode(key.public_key().public_bytes_raw()).decode()
    body = prepare(folder, SHA, VERSION, lock, ORIGIN, public, tmp_path / "draft.json")
    signed = tmp_path / "signed.json"

    def sign(data):
        record = dict(data)
        record["signature"] = base64.b64encode(key.sign(canonical(data))).decode()
        signed.write_bytes(canonical(record))

    sign(body)
    args = (folder, SHA, VERSION, lock, ORIGIN, public, signed, tmp_path / "feed")
    return args, body, sign


def test_verified_feed_stays_unaccepted(handoff):
    args, _, _ = handoff
    receipt = stage(*args)
    root = args[-1]
    assert receipt["status"] == "SIGNED_NOT_ACCEPTED"
    assert receipt["publication"] == "NOT_PERFORMED"
    assert {p.name for p in root.iterdir()} == {
        "windows",
        "windows.ps1",
        "WINDOWS_SIGNED_REVIEW_RECEIPT.json",
    }
    release = root / "windows" / VERSION
    assert (release / candidate.BINARY).read_bytes() == (
        args[0] / candidate.BINARY
    ).read_bytes()
    assert (release / "manifest.json").read_bytes() == args[-2].read_bytes()
    assert (
        "https://public.example/releases/windows-agent/"
        in (root / "windows.ps1").read_text()
    )
    app = FastAPI()
    install_distribution_routes(app, str(root), public_base_url=ORIGIN)
    with TestClient(app) as client:
        assert client.head("/install/windows-standard-ready").status_code == 503
        assert client.head("/install/linux-standard-ready").status_code == 503


@pytest.mark.parametrize(
    "field,value",
    [
        ("source_commit_sha", "b" * 40),
        ("version", "0.9.0-rc9"),
        ("signing_key_id", "wrong"),
        ("purpose", "privileged-helper"),
    ],
)
def test_valid_signature_for_wrong_review_is_rejected(handoff, field, value):
    args, body, sign = handoff
    body[field] = value
    sign(body)
    with pytest.raises(ValueError, match="differs"):
        stage(*args)
    assert not args[-1].exists()


def test_signed_wrong_artifact_rejected(handoff):
    args, body, sign = handoff
    body["artifacts"][0]["sha256"] = "c" * 64
    sign(body)
    with pytest.raises(ValueError, match="differs"):
        stage(*args)


def test_invalid_signature_rejected(handoff):
    args, _, _ = handoff
    record = json.loads(args[-2].read_bytes())
    record["signature"] = base64.b64encode(b"\0" * 64).decode()
    args[-2].write_bytes(canonical(record))
    with pytest.raises(InvalidSignature):
        stage(*args)


def test_candidate_tamper_rejected(handoff):
    args, _, _ = handoff
    (args[0] / candidate.BINARY).write_bytes(fixture() + b"x")
    with pytest.raises(ValueError):
        stage(*args)
    assert not args[-1].exists()


def test_existing_feed_never_overwritten(handoff):
    args, _, _ = handoff
    args[-1].mkdir()
    marker = args[-1] / "marker"
    marker.write_text("existing")
    with pytest.raises(FileExistsError):
        stage(*args)
    assert marker.read_text() == "existing"
