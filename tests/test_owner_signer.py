import base64
import json
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from commandcore_agent import owner_signer as signer
from commandcore_agent.owner_job import verify_job

DEVICE = str(uuid.UUID("12345678-1234-4234-8234-123456789abc"))
AUDIENCE = "https://fixture.invalid"


@pytest.fixture
def paths(tmp_path, monkeypatch):
    monkeypatch.setattr(signer, "_tty", lambda: None)
    monkeypatch.setattr(signer, "_password", lambda _: b"fixture-passphrase")
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "key.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"fixture-passphrase"),
        )
    )
    path.chmod(0o600)
    request = tmp_path / "proposal.json"
    request.write_text(
        json.dumps(
            {
                "tool": "fs.write",
                "arguments": {"path": "/fixture", "data": "\u001b[2J\u202e"},
            }
        )
    )
    return key, path, request, tmp_path / "signed.json"


def test_exact_display_and_sign(paths, monkeypatch, capsys):
    key, path, request, output = paths
    displayed = []

    def confirm(prompt):
        displayed.append(capsys.readouterr().out)
        # An untrusted proposal may change after preview; signed bytes may not.
        request.write_text('{"tool":"shell.exec","arguments":{"command":"changed"}}')
        return prompt.split("type ", 1)[1].removesuffix(": ")

    monkeypatch.setattr("builtins.input", confirm)
    signer.approve(path, request, output, device_id=DEVICE, audience=AUDIENCE)
    envelope = json.loads(output.read_text())
    payload = base64.b64decode(envelope["payload_b64"])
    assert payload.decode() in displayed[0]
    assert "\x1b" not in displayed[0] and "\u202e" not in displayed[0]
    job = verify_job(
        envelope,
        public_key=key.public_key().public_bytes_raw(),
        device_id=DEVICE,
        audience=AUDIENCE,
        now=json.loads(payload)["issued_at"],
        maximum_profile="FULL_CONTROL",
    )
    assert job["tool"] == "fs.write" and job["arguments"]["path"] == "/fixture"
    assert output.stat().st_mode & 0o777 == 0o600


def test_decline_and_expiry_never_output(paths, monkeypatch):
    _, path, request, output = paths
    monkeypatch.setattr("builtins.input", lambda _: "NO")
    with pytest.raises(ValueError, match="declined"):
        signer.approve(path, request, output, device_id=DEVICE, audience=AUDIENCE)
    assert not output.exists()
    ticks = iter((1000, 1000, 1060))
    monkeypatch.setattr(signer.time, "time", lambda: next(ticks))
    monkeypatch.setattr(
        "builtins.input", lambda prompt: prompt.split("type ", 1)[1].removesuffix(": ")
    )
    with pytest.raises(ValueError, match="expired"):
        signer.approve(path, request, output, device_id=DEVICE, audience=AUDIENCE)
    assert not output.exists()


def test_noninteractive_refuses_before_file_read(monkeypatch):
    monkeypatch.setattr(signer.os, "isatty", lambda _: False)
    with pytest.raises(ValueError, match="interactive"):
        signer.approve(
            Path("/missing"),
            Path("/missing"),
            Path("/missing"),
            device_id=DEVICE,
            audience=AUDIENCE,
        )


@pytest.mark.parametrize(
    "raw",
    [
        b'{"tool":"fs.write","arguments":{"x":1,"x":2}}',
        b'{"tool":"shell.exec","arguments":{"command":"fixture"}}',
        b'{"tool":"fs.read","arguments":{"owner_job":{}}}',
        b'{"tool":"fs.write","arguments":{"data":1.5}}',
        b'{"tool":"system.reboot","arguments":{}}',
    ],
)
def test_untrusted_proposals_rejected(raw):
    with pytest.raises(ValueError):
        signer.prepare_job(raw, device_id=DEVICE, audience=AUDIENCE, now=1000)


def test_insecure_key_and_existing_output_rejected(paths, monkeypatch):
    _, path, request, output = paths
    path.chmod(0o644)
    with pytest.raises(ValueError, match="private"):
        signer.approve(path, request, output, device_id=DEVICE, audience=AUDIENCE)
    path.chmod(0o600)
    output.write_text("existing")
    with pytest.raises(FileExistsError):
        signer.approve(path, request, output, device_id=DEVICE, audience=AUDIENCE)
    assert output.read_text() == "existing"


def test_key_creation_refuses_overwrite(tmp_path, monkeypatch):
    monkeypatch.setattr(signer, "_tty", lambda: None)
    monkeypatch.setattr(signer, "_password", lambda _: b"fixture-passphrase")
    monkeypatch.setattr("builtins.input", lambda _: "CREATE")
    path = tmp_path / "new.pem"
    pub = signer.create_key(path)
    old = path.read_bytes()
    key = serialization.load_pem_private_key(old, password=b"fixture-passphrase")
    assert base64.b64decode(pub) == key.public_key().public_bytes_raw()
    assert path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        signer.create_key(path)
    assert path.read_bytes() == old
