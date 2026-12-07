"""Generate pinned installer files from an already signed release manifest.

Offline operator build tool; never handles a signing private key. The verifier
pin comes from the signed Windows artifact, not a mutable network response.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import shlex
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def _unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_release_manifest_key")
        result[key] = value
    return result


def package(
    manifest: Path,
    public: str,
    output: Path,
    manifest_url: str = "",
    linux_only: bool = False,
) -> None:
    raw = manifest.read_bytes()
    if len(raw) > 1_048_576:
        raise ValueError("manifest_too_large")
    data = json.loads(raw, object_pairs_hook=_unique_keys)
    canonical = json.dumps(
        {k: v for k, v in data.items() if k != "signature"},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode()
    Ed25519PublicKey.from_public_bytes(base64.b64decode(public, validate=True)).verify(
        base64.b64decode(data["signature"], validate=True), canonical
    )
    # Retained, externally signed 0.9.0-rc7 deployments use the original
    # immutable product identifier. Accept it ONLY for that exact version,
    # matching install/linux.sh; Ed25519 verification above is still mandatory.
    product = data.get("product")
    legacy = (
        data.get("version") == "0.9.0-rc7"
        and isinstance(product, str)
        and hashlib.sha256(product.encode()).hexdigest()
        == "6c72f9dc3d73777e2e9677ad030fa6f3863b0e98a0c63293b2ad36b16e46ca9d"
    )
    if data.get("schema_version") != 1 or not (
        product == "commandcore-agent" or legacy
    ):
        raise ValueError("wrong_release_product")
    # New signed releases must bind the manifest key identity to the independently
    # supplied verification key. Only retained legacy rc7 lacks this field.
    expected_key_id = hashlib.sha256(
        base64.b64decode(public, validate=True)
    ).hexdigest()[:16]
    if not legacy and data.get("signing_key_id") != expected_key_id:
        raise ValueError("signing_key_id_mismatch")
    matches = [
        a
        for a in data["artifacts"]
        if a.get("platform") == ("linux" if linux_only else "windows")
        and a.get("architecture") == "x86_64"
        and a.get("kind") == "executable"
    ]
    if len(matches) != 1:
        raise ValueError("no_unique_windows_verifier")
    artifact = matches[0]
    if type(artifact.get("size")) is not int or not 0 < artifact["size"] <= 134_217_728:
        raise ValueError("invalid_artifact_size")
    url = urlsplit(artifact["url"])
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username
        or url.password
        or url.fragment
    ):
        raise ValueError("verifier_requires_https")
    # The URL becomes a PowerShell literal; reject control characters and escape
    # apostrophes. The embedded public key and hash have strict alphabets.
    if any(ord(c) < 32 for c in artifact["url"]) or not re.fullmatch(
        "[a-f0-9]{64}", artifact["sha256"]
    ):
        raise ValueError("invalid_verifier_pin")
    root = Path(__file__).resolve().parents[1]
    if manifest_url:
        parsed = urlsplit(manifest_url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.fragment
            or any(ord(c) < 32 for c in manifest_url)
        ):
            raise ValueError("manifest_requires_https")
    windows = (root / "install/windows.ps1").read_text(encoding="utf-8")
    if manifest_url:
        origin = urlsplit(manifest_url)
        server_origin = f"{origin.scheme}://{origin.netloc}"
        windows = windows.replace(
            "[string]$Server = 'https://commandcore.example.com'",
            "[string]$Server = '" + server_origin.replace("'", "''") + "'",
            1,
        )
        windows = windows.replace(
            "[string]$ManifestUrl = ''",
            "[string]$ManifestUrl = '" + manifest_url.replace("'", "''") + "'",
            1,
        )
    for token, value in {
        "__COMMANDCORE_RELEASE_PUBLIC_KEY__": public,
        "__COMMANDCORE_VERIFIER_URL__": artifact["url"].replace("'", "''"),
        "__COMMANDCORE_VERIFIER_SHA256__": artifact["sha256"],
    }.items():
        if windows.count(token) != 1:
            raise ValueError("installer_template_pin_mismatch")
        windows = windows.replace(token, value)
    linux = (root / "install/linux.sh").read_text(encoding="utf-8")
    if manifest_url:
        origin = urlsplit(manifest_url)
        server_origin = f"{origin.scheme}://{origin.netloc}"
        placeholder = "server=https://commandcore.example.com"
        if linux.count(placeholder) != 1:
            raise ValueError("installer_template_server_pin_mismatch")
        linux = linux.replace(placeholder, "server=" + shlex.quote(server_origin), 1)
    if manifest_url:
        linux = linux.replace(
            "manifest=\n",
            "manifest='" + manifest_url.replace("'", "'\"'\"'") + "'\n",
            1,
        )
    linux = linux.replace(
        "set -eu\n",
        f"set -eu\nCOMMANDCORE_RELEASE_PUBLIC_KEY_B64='{public}'\nexport COMMANDCORE_RELEASE_PUBLIC_KEY_B64\n",
        1,
    )
    output.mkdir(parents=True, exist_ok=True)
    if not linux_only:
        (output / "windows.ps1").write_text(windows, encoding="utf-8", newline="\n")
    (output / "linux.sh").write_text(linux, encoding="utf-8", newline="\n")
    (output / "manifest.json").write_bytes(raw)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--public-key", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--manifest-url", default="")
    parser.add_argument("--linux-only", action="store_true")
    args = parser.parse_args()
    package(
        args.manifest, args.public_key, args.output, args.manifest_url, args.linux_only
    )
    print("Generated pinned installer candidates; platform acceptance still required.")
