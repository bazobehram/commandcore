"""Exercise the reviewed signer with ephemeral keys, never the real vault."""

import base64
import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_package_unsigned_windows_candidate import SHA, VERSION, candidate, fixture
import sign_windows_agent_review as signer
from verify_windows_helper_probe_release import canonical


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
    public = base64.b64encode(raw).decode()
    fingerprint = hashlib.sha256(raw).hexdigest()
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "release-public-key.txt").write_text(public)
    (vault / "release-seed.dpapi").write_bytes(b"not-a-real-vault")
    events = []

    def approved(manifest, trusted):
        assert trusted == fingerprint
        assert manifest["source_commit_sha"] == SHA
        events.append("approval")

    def sign_fixture(actual_vault, draft, output):
        assert actual_vault == vault
        assert events == ["approval"]
        body = json.loads(draft.read_bytes())
        body["signature"] = base64.b64encode(key.sign(canonical(body))).decode()
        output.write_bytes(canonical(body))
        events.append("sign")

    monkeypatch.setattr(signer, "approve", approved)
    monkeypatch.setattr(signer, "sign", sign_fixture)
    args = dict(
        vault=vault,
        trusted_public_key_sha256=fingerprint,
        candidate=folder,
        source_sha=SHA,
        version=VERSION,
        cargo_lock=lock,
        origin="https://public.example",
        output=tmp_path / "signed",
    )
    return args, events


def test_signed_review_only(review):
    args, events = review
    receipt = signer.sign_reviewed(**args)
    assert events == ["approval", "sign"]
    assert receipt["status"] == "SIGNED_NOT_ACCEPTED"
    assert not (args["output"] / "windows-standard-onboarding.json").exists()
    assert not (args["output"] / "windows-standard-acceptance.json").exists()
    assert (args["output"] / "windows" / VERSION / candidate.BINARY).is_file()


def test_wrong_fingerprint_never_signs(review):
    args, events = review
    args["trusted_public_key_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="fingerprint"):
        signer.sign_reviewed(**args)
    assert events == []
    assert not args["output"].exists()


def test_declined_approval_never_signs(review, monkeypatch):
    args, events = review

    def decline(*_):
        raise PermissionError("declined")

    monkeypatch.setattr(signer, "approve", decline)
    with pytest.raises(PermissionError):
        signer.sign_reviewed(**args)
    assert events == []
    assert not args["output"].exists()


def test_changed_candidate_after_approval_is_denied(review, monkeypatch):
    args, events = review

    def change(*_):
        events.append("approval")
        binary = args["candidate"] / candidate.BINARY
        binary.write_bytes(binary.read_bytes() + b"x")

    monkeypatch.setattr(signer, "approve", change)
    with pytest.raises(ValueError):
        signer.sign_reviewed(**args)
    assert events == ["approval"]
    assert not args["output"].exists()


def test_existing_output_untouched(review):
    args, events = review
    args["output"].mkdir()
    marker = args["output"] / "marker"
    marker.write_text("existing")
    with pytest.raises(FileExistsError):
        signer.sign_reviewed(**args)
    assert events == []
    assert marker.read_text() == "existing"
