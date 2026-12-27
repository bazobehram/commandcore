import hashlib
import json
import sys
import zipfile
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from test_sign_helper_release_offline import assets, load
from test_verify_public_feed_staging import ORIGIN, VERSION, signed_fixture

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from stage_full_control_feed import stage


def fixture(tmp_path, minors=("3.12",)):
    feed, key, fingerprint, _, signer = signed_fixture(tmp_path, ("x86_64", "arm64"))
    # Existing installer packager may produce an uninstall script; use an explicit fixture.
    (feed / "uninstall-linux.sh").write_text("#!/bin/sh\n")
    (feed / "linux-standard-onboarding.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "server_url": ORIGIN,
                "agent_public_key_b64": key.read_text().strip(),
                "installer_sha256": hashlib.sha256(
                    (feed / "linux.sh").read_bytes()
                ).hexdigest(),
            }
        )
    )
    # Build a valid RC7 helper using the SAME disposable Agent signing key.
    helper = tmp_path / "helper"
    helper.mkdir()
    pem, bundle, wheels = assets(helper)
    pem.write_bytes(
        signer.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    wheel = next(wheels.glob("commandcore_agent-*.whl"))
    new_wheel = wheel.with_name(wheel.name.replace("0.9.0rc7", "0.9.0rc8"))
    with zipfile.ZipFile(wheel) as original, zipfile.ZipFile(new_wheel, "w") as updated:
        for name in original.namelist():
            updated.writestr(
                name.replace("0.9.0rc7", "0.9.0rc8"),
                original.read(name).replace(b"0.9.0rc7", b"0.9.0rc8"),
            )
    wheel.unlink()
    bundle.unlink()
    load("build_helper_bundle").build(new_wheel, bundle, version=VERSION)
    signed = tmp_path / "signed"
    signed.mkdir()
    offline = load("sign_helper_release_offline")
    for minor in minors:
        for arch in ("x86_64", "arm64"):
            candidate = helper / f"commandcore-helper-linux-{arch}.tar.gz"
            if candidate != bundle:
                candidate.write_bytes(bundle.read_bytes())
            offline.sign_to_directory(
                pem,
                candidate,
                wheels,
                signed / f"signed-{arch}-py{minor.replace('.', '')}",
                VERSION,
                arch,
                minor,
                "a" * 40,
            )
    bootstrap = tmp_path / "bootstrap.py"
    bootstrap.write_text("# fixture")
    return {
        "current": feed,
        "signed_root": signed,
        "output": tmp_path / "result",
        "public_key_file": key,
        "fingerprint": fingerprint,
        "origin": ORIGIN,
        "version": VERSION,
        "source": "a" * 40,
        "bootstrap": bootstrap,
        "bootstrap_sha256": hashlib.sha256(bootstrap.read_bytes()).hexdigest(),
    }


def test_wrong_source_blocks_without_touching_feed(tmp_path):
    args = fixture(tmp_path)
    old = (args["current"] / "manifest.json").read_bytes()
    with pytest.raises(ValueError, match="source"):
        stage(**(args | {"source": "b" * 40}))
    assert not args["output"].exists()
    assert (args["current"] / "manifest.json").read_bytes() == old


def test_missing_signature_never_publishes(tmp_path):
    args = fixture(tmp_path)
    (args["signed_root"] / "signed-arm64-py312" / "manifest.signed.json").unlink()
    with pytest.raises((ValueError, InvalidSignature)):
        stage(**args)
    assert not args["output"].exists()


def test_stages_both_architectures_without_changing_standard(tmp_path):
    args = fixture(tmp_path)
    result = stage(**args)
    assert result["status"] == "verified_staging_only"
    assert result["targets"] == ["arm64:3.12", "x86_64:3.12"]
    assert not result["published"]
    cfg = json.loads((args["output"] / "linux-onboarding.json").read_text())
    assert cfg["helper_public_key_b64"] == cfg["agent_public_key_b64"]
    for path in args["current"].rglob("*"):
        if path.is_file():
            assert (
                args["output"] / path.relative_to(args["current"])
            ).read_bytes() == path.read_bytes()
    with pytest.raises(FileExistsError):
        stage(**args)


def test_stage_new_runtime_preserves_existing_signed_targets(tmp_path):
    args = fixture(tmp_path, ("3.12", "3.14"))
    report = stage(**args, python_minor=["3.12", "3.14"])
    assert set(report["targets"]) == {
        "arm64:3.12",
        "x86_64:3.12",
        "arm64:3.14",
        "x86_64:3.14",
    }
    assert not report["published"]
    for arch in ("arm64", "x86_64"):
        assert (
            args["output"]
            / "helpers"
            / f"v{VERSION}-linux-{arch}-py314"
            / "manifest.signed.json"
        ).is_file()


def test_missing_new_runtime_pair_blocks_staging(tmp_path):
    args = fixture(tmp_path, ("3.12",))
    with pytest.raises((ValueError, FileNotFoundError)):
        stage(**args, python_minor=["3.12", "3.14"])
    assert not args["output"].exists()
