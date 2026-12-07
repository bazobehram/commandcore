"""Exercise actual ephemeral PEM signing, never operator custody."""

import base64
import hashlib
import os

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PrivateFormat,
    NoEncryption,
)
from test_package_unsigned_windows_candidate import SHA, VERSION, candidate, fixture
import sign_windows_agent_review_offline as signer

pytestmark = pytest.mark.skipif(
    os.name != "posix", reason="offline PEM custody is POSIX-only"
)


def store_key(path, key):
    path.write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    path.chmod(0o600)


@pytest.fixture
def review(tmp_path, monkeypatch):
    binary = tmp_path / "commandcore-agent-rust.exe"
    binary.write_bytes(fixture())
    lock = tmp_path / "Cargo.lock"
    lock.write_text("fixture")
    folder = tmp_path / "candidate"
    candidate.prepare(binary, folder, SHA, VERSION, lock)
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes_raw()
    private = tmp_path / "isolated.pem"
    store_key(private, key)
    events = []
    original_load = signer.load_private_key

    def approve(manifest, fingerprint):
        assert fingerprint == hashlib.sha256(raw).hexdigest()
        assert manifest["source_commit_sha"] == SHA
        events.append("approve")

    def load(path):
        assert events == ["approve"]
        events.append("key-read")
        return original_load(path)

    monkeypatch.setattr(signer, "approve", approve)
    monkeypatch.setattr(signer, "load_private_key", load)
    return dict(
        private_key=private,
        public_key=base64.b64encode(raw).decode(),
        trusted_public_key_sha256=hashlib.sha256(raw).hexdigest(),
        candidate=folder,
        source_sha=SHA,
        version=VERSION,
        cargo_lock=lock,
        origin="https://public.example",
        output=tmp_path / "signed",
    ), events


def test_actual_offline_pem_signature_and_no_acceptance(review):
    args, events = review
    receipt = signer.sign_reviewed(**args)
    assert events == ["approve", "key-read"]
    assert receipt["status"] == "SIGNED_NOT_ACCEPTED"
    assert receipt["publication"] == "NOT_PERFORMED"
    assert {p.name for p in args["output"].iterdir()} == {
        "windows",
        "windows.ps1",
        "WINDOWS_SIGNED_REVIEW_RECEIPT.json",
    }
    assert (args["output"] / "windows" / VERSION / candidate.BINARY).is_file()


def test_fingerprint_mismatch_before_key_read(review):
    args, events = review
    args["trusted_public_key_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="fingerprint"):
        signer.sign_reviewed(**args)
    assert events == []
    assert not args["output"].exists()


def test_declined_operator_never_reads_key(review, monkeypatch):
    args, events = review

    def decline(*_):
        raise PermissionError("declined")

    monkeypatch.setattr(signer, "approve", decline)
    with pytest.raises(PermissionError):
        signer.sign_reviewed(**args)
    assert events == []
    assert not args["output"].exists()


def test_candidate_change_before_key_read(review, monkeypatch):
    args, events = review

    def change(*_):
        events.append("approve")
        (args["candidate"] / candidate.BINARY).write_bytes(fixture() + b"x")

    monkeypatch.setattr(signer, "approve", change)
    with pytest.raises(ValueError):
        signer.sign_reviewed(**args)
    assert events == ["approve"]
    assert not args["output"].exists()


def test_wrong_key_never_outputs_release(review):
    args, _ = review
    store_key(args["private_key"], Ed25519PrivateKey.generate())
    with pytest.raises(ValueError, match="does not match"):
        signer.sign_reviewed(**args)
    assert not args["output"].exists()


def test_insecure_key_permissions_rejected(review):
    args, _ = review
    args["private_key"].chmod(0o644)
    with pytest.raises(PermissionError):
        signer.sign_reviewed(**args)
    assert not args["output"].exists()


def test_existing_output_never_overwritten(review):
    args, events = review
    args["output"].mkdir()
    marker = args["output"] / "marker"
    marker.write_text("existing")
    with pytest.raises(FileExistsError):
        signer.sign_reviewed(**args)
    assert events == []
    assert marker.read_text() == "existing"
