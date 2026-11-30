"""Ephemeral-key tests; never use an existing operator vault."""

import base64
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_sign_helper_release_offline import assets

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import sign_helper_release_windows as signer
import sign_release_windows as windows


def setup(tmp_path):
    _, bundle, wheels = assets(tmp_path)
    vault = tmp_path / "vault"
    vault.mkdir()
    private = Ed25519PrivateKey.generate()
    raw = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    (vault / "release-public-key.txt").write_text(base64.b64encode(raw).decode())
    seed = private.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    (vault / "release-seed.dpapi").write_bytes(
        windows.dpapi(seed) if os.name == "nt" else b"disposable-test-fixture"
    )
    kwargs = {
        "vault": vault,
        "trusted_public_key_sha256": hashlib.sha256(raw).hexdigest(),
        "bundle": bundle,
        "wheelhouse": wheels,
        "output": tmp_path / "signed",
        "version": "0.9.0-rc7",
        "architecture": "x86_64",
        "python_minor": "3.12",
        "reviewed_source_commit": "a" * 40,
    }
    return private, kwargs


def test_sign_and_verify_disposable_helper(tmp_path, monkeypatch):
    private, kwargs = setup(tmp_path)
    monkeypatch.setattr(signer, "local_approval", lambda *args: None)
    if os.name != "nt":

        def fake_sign(vault, source, output):
            data = json.loads(source.read_bytes())
            data["signature"] = base64.b64encode(
                private.sign(source.read_bytes())
            ).decode()
            output.write_text(json.dumps(data))

        monkeypatch.setattr(signer, "sign", fake_sign)
    result = signer.sign_reviewed(**kwargs)
    assert result["signed"] and not result["device_installation"]
    assert (kwargs["output"] / "manifest.signed.json").is_file()
    with pytest.raises(FileExistsError):
        signer.sign_reviewed(**kwargs)


def test_wrong_vault_key_blocks_signing(tmp_path, monkeypatch):
    _, kwargs = setup(tmp_path)
    kwargs["trusted_public_key_sha256"] = "b" * 64
    monkeypatch.setattr(signer, "sign", lambda *args: pytest.fail("must not sign"))
    with pytest.raises(ValueError, match="fingerprint mismatch"):
        signer.sign_reviewed(**kwargs)
    assert not kwargs["output"].exists()


def test_declined_approval_does_not_sign(tmp_path, monkeypatch):
    _, kwargs = setup(tmp_path)

    def decline(*args):
        raise PermissionError("declined")

    monkeypatch.setattr(signer, "local_approval", decline)
    monkeypatch.setattr(signer, "sign", lambda *args: pytest.fail("must not sign"))
    with pytest.raises(PermissionError, match="declined"):
        signer.sign_reviewed(**kwargs)
    assert not kwargs["output"].exists()


def test_noninteractive_console_refused():
    if not (os.name == "nt" and sys.stdin.isatty() and sys.stdout.isatty()):
        with pytest.raises(PermissionError, match="local Windows"):
            signer.local_approval({}, "a" * 64)
