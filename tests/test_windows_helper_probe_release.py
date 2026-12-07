"""Ephemeral signatures and synthetic PE metadata; no service installation."""

import base64
import hashlib
import json
import struct
import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from verify_windows_helper_probe_release import (
    FILENAME,
    MANIFEST,
    canonical,
    prepare_manifest,
    verify,
)


def pe_fixture():
    data = bytearray(128)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 64)
    data[64:68] = b"PE\0\0"
    struct.pack_into("<H", data, 68, 0x8664)
    struct.pack_into("<H", data, 84, 2)
    struct.pack_into("<H", data, 88, 0x20B)
    return data


@pytest.fixture
def candidate(tmp_path):
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    binary = tmp_path / FILENAME
    binary.write_bytes(pe_fixture())
    args = (
        tmp_path,
        base64.b64encode(public).decode(),
        hashlib.sha256(public).hexdigest(),
        "0.9.0-rc8",
        "a" * 40,
    )
    body = prepare_manifest(binary, args[3], args[4])

    def sign(data):
        signed = dict(data)
        signed["signature"] = base64.b64encode(key.sign(canonical(data))).decode()
        (tmp_path / MANIFEST).write_bytes(canonical(signed))

    sign(body)
    return args, body, sign


def test_verified_probe_is_not_production_helper(candidate):
    args, _, _ = candidate
    assert verify(*args)["kind"] == "windows-helper-probe-fixture"


@pytest.mark.parametrize(
    "field,value",
    [
        ("purpose", "production"),
        ("product", "other"),
        ("version", "0.9.0-rc9"),
        ("source_commit_sha", "b" * 40),
        ("schema_version", True),
        ("extra", "unexpected"),
    ],
)
def test_valid_signature_does_not_override_reviewed_metadata(candidate, field, value):
    args, body, sign = candidate
    body[field] = value
    sign(body)
    with pytest.raises(ValueError):
        verify(*args)


@pytest.mark.parametrize("kind", ["executable", "privileged-helper"])
def test_production_artifact_kind_substitution(candidate, kind):
    args, body, sign = candidate
    body["artifacts"][0]["kind"] = kind
    sign(body)
    with pytest.raises(ValueError):
        verify(*args)


def test_tampering(candidate):
    args, _, _ = candidate
    binary = args[0] / FILENAME
    binary.write_bytes(binary.read_bytes() + b"changed")
    with pytest.raises(ValueError):
        verify(*args)


def test_invalid_signature(candidate):
    args, _, _ = candidate
    path = args[0] / MANIFEST
    data = json.loads(path.read_bytes())
    data["signature"] = base64.b64encode(b"\0" * 64).decode()
    path.write_bytes(canonical(data))
    with pytest.raises(InvalidSignature):
        verify(*args)


def test_duplicate_keys(candidate):
    args, _, _ = candidate
    path = args[0] / MANIFEST
    path.write_bytes(b'{"schema_version":1,' + path.read_bytes()[1:])
    with pytest.raises(ValueError, match="duplicate"):
        verify(*args)


def test_wrong_fingerprint(candidate):
    args, _, _ = candidate
    with pytest.raises(ValueError, match="fingerprint"):
        verify(args[0], args[1], "b" * 64, *args[3:])


def test_unexpected_inventory(candidate):
    args, _, _ = candidate
    (args[0] / "unexpected.txt").write_text("fixture")
    with pytest.raises(ValueError, match="inventory"):
        verify(*args)


def test_wrong_pe_architecture(candidate):
    args, _, _ = candidate
    binary = args[0] / FILENAME
    data = pe_fixture()
    struct.pack_into("<H", data, 68, 0xAA64)
    binary.write_bytes(data)
    with pytest.raises(ValueError, match="x64"):
        verify(*args)
