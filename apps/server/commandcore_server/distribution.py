"""Public, read-only routes for explicitly published release files."""

import base64
import hashlib
import json
import re
import shlex
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, Response


def _read_published(root: Path, name: str, limit: int) -> bytes:
    path = root / name
    if path.resolve() != path or not path.is_file():
        raise ValueError("unpublished file")
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise ValueError("invalid published file size")
    return data


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate release field")
        result[key] = value
    return result


def _standard_linux_script(root: Path, public_base_url: str) -> str:
    """Only generate a Standard wrapper for an explicitly pinned signed local feed.

    The operator verifies artifact provenance and lifecycle before publication.
    At runtime verify the signed manifest, pinned script and artifact presence;
    the installer verifies downloaded artifact bytes again before activation.
    """
    config = json.loads(
        _read_published(root, "linux-standard-onboarding.json", 8192),
        object_pairs_hook=_unique_object,
    )
    if (
        not isinstance(config, dict)
        or set(config)
        != {"schema_version", "server_url", "agent_public_key_b64", "installer_sha256"}
        or config["schema_version"] != 1
    ):
        raise ValueError("invalid onboarding config")
    origin = config["server_url"]
    if not isinstance(origin, str):
        raise TypeError("invalid origin")
    parsed = urlsplit(origin)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or any(ord(c) <= 32 or ord(c) == 127 for c in origin)
        or origin.rstrip("/") != public_base_url.rstrip("/")
    ):
        raise ValueError("release origin mismatch")
    origin = origin.rstrip("/")
    public = base64.b64decode(config["agent_public_key_b64"], validate=True)
    if len(public) != 32:
        raise ValueError("invalid public key")
    script = _read_published(root, "linux.sh", 65536)
    if hashlib.sha256(script).hexdigest() != config["installer_sha256"]:
        raise ValueError("installer pin mismatch")
    body = script.decode("utf-8")
    if (
        not body.startswith("#!/bin/sh\n")
        or "--no-full-control-preparation" not in body
    ):
        raise ValueError("unsupported installer")
    manifest = json.loads(
        _read_published(root, "manifest.json", 1048576),
        object_pairs_hook=_unique_object,
    )
    if not isinstance(manifest, dict):
        raise TypeError("invalid manifest")
    version = manifest.get("version")
    if (
        manifest.get("schema_version") != 1
        or manifest.get("product") != "commandcore-agent"
        or not isinstance(version, str)
        or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc[0-9]+)?", version)
        or manifest.get("signing_key_id") != hashlib.sha256(public).hexdigest()[:16]
    ):
        raise ValueError("invalid manifest identity")
    signature = base64.b64decode(manifest["signature"], validate=True)
    Ed25519PublicKey.from_public_bytes(public).verify(
        signature,
        json.dumps(
            {k: v for k, v in manifest.items() if k != "signature"},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode(),
    )
    names = {
        ("linux", "x86_64"): "commandcore-agent-linux-x86_64",
        ("linux", "arm64"): "commandcore-agent-linux-arm64",
        ("windows", "x86_64"): "commandcore-agent-windows-x86_64.exe",
    }
    artifacts = manifest["artifacts"]
    if not isinstance(artifacts, list) or len(artifacts) not in (2, 3):
        raise ValueError("both native Linux architectures required")
    seen = set()
    for item in artifacts:
        if not isinstance(item, dict) or not isinstance(item.get("architecture"), str):
            raise TypeError("invalid artifact")
        platform = item.get("platform")
        if not isinstance(platform, str):
            raise TypeError("invalid platform")
        target = (platform, item["architecture"])
        if target in seen or target not in names:
            raise ValueError("duplicate or unsupported target")
        seen.add(target)
        name = names[target]
        relative = f"{version}/{name}"
        file = root / relative
        size = item["size"]
        if (
            item.get("filename") != name
            or item.get("kind") != "executable"
            or item.get("implementation", "rust") != "rust"
            or item.get("url") != f"{origin}/releases/agent/{relative}"
            or not isinstance(item.get("sha256"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"])
            or type(size) is not int
            or not 0 < size <= 134217728
            or file.resolve() != file
            or not file.is_file()
            or file.stat().st_size != size
        ):
            raise ValueError("invalid or missing artifact")
    if not {("linux", "x86_64"), ("linux", "arm64")} <= seen:
        raise ValueError("both native Linux architectures required")
    return (
        "#!/bin/sh\n# Reviewed Standard-only installation pins.\n"
        + "export COMMANDCORE_RELEASE_PUBLIC_KEY_B64="
        + shlex.quote(config["agent_public_key_b64"])
        + "\n"
        + "set -- --server "
        + shlex.quote(origin)
        + " --no-full-control-preparation\n"
        + body
    )


def _windows_ready_script(root: Path, public_base_url: str) -> str:
    """Opt-in Windows readiness; publish only after real lifecycle acceptance.

    Use the same signed multi-platform manifest for install and update.
    """
    config = json.loads(
        _read_published(root, "windows-onboarding.json", 8192),
        object_pairs_hook=_unique_object,
    )
    if (
        set(config)
        != {"schema_version", "server_url", "agent_public_key_b64", "installer_sha256"}
        or config["schema_version"] != 1
    ):
        raise ValueError("invalid Windows onboarding config")
    origin = config["server_url"]
    # Reuse the existing accepted Linux trust anchor and HTTPS origin.
    _standard_linux_script(root, public_base_url)
    standard = json.loads(
        _read_published(root, "linux-standard-onboarding.json", 8192),
        object_pairs_hook=_unique_object,
    )
    if (
        origin != standard["server_url"]
        or config["agent_public_key_b64"] != standard["agent_public_key_b64"]
    ):
        raise ValueError("Windows release trust mismatch")
    public = base64.b64decode(config["agent_public_key_b64"], validate=True)
    origin = origin.rstrip("/")
    raw = _read_published(root, "windows.ps1", 65536)
    if hashlib.sha256(raw).hexdigest() != config["installer_sha256"]:
        raise ValueError("Windows installer digest mismatch")
    body = raw.decode("utf-8")
    manifest = json.loads(
        _read_published(root, "manifest.json", 1048576),
        object_pairs_hook=_unique_object,
    )
    version = manifest["version"]
    if (
        manifest["schema_version"] != 1
        or manifest["product"] != "commandcore-agent"
        or not isinstance(version, str)
        or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc[0-9]+)?", version)
        or manifest["signing_key_id"] != hashlib.sha256(public).hexdigest()[:16]
    ):
        raise ValueError("invalid Windows manifest identity")
    Ed25519PublicKey.from_public_bytes(public).verify(
        base64.b64decode(manifest["signature"], validate=True),
        json.dumps(
            {k: v for k, v in manifest.items() if k != "signature"},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode(),
    )
    items = [
        item for item in manifest["artifacts"] if item.get("platform") == "windows"
    ]
    if len(items) != 1:
        raise ValueError("exact Windows x86_64 artifact required")
    item = items[0]
    name = "commandcore-agent-windows-x86_64.exe"
    relative = f"{version}/{name}"
    file = root / relative
    digest, size = item["sha256"], item["size"]
    url = f"{origin}/releases/agent/{relative}"
    if (
        item["filename"] != name
        or item["platform"] != "windows"
        or item["architecture"] != "x86_64"
        or item["kind"] != "executable"
        or item.get("implementation", "rust") != "rust"
        or item["url"] != url
        or not isinstance(digest, str)
        or not re.fullmatch(r"[a-f0-9]{64}", digest)
        or type(size) is not int
        or not 0 < size <= 134217728
        or file.resolve() != file
        or not file.is_file()
        or file.stat().st_size != size
    ):
        raise ValueError("invalid Windows artifact")
    for field, value in (
        ("ManifestUrl", origin + "/releases/agent/manifest.json"),
        ("ReleasePublicKey", config["agent_public_key_b64"]),
        ("VerifierUrl", url),
        ("VerifierSha256", digest),
    ):
        if body.count(f"[string]${field} = '{value}'") != 1:
            raise ValueError("Windows installer pin mismatch")
    _read_published(root, "uninstall-windows.ps1", 65536)
    return body


def _helper_targets(root: Path, data: dict, public_base_url: str) -> dict[str, str]:
    """Validate the same-origin signed helper inventory for every advertised target."""
    origin = data["server_url"].rstrip("/")
    if origin != public_base_url.rstrip("/"):
        raise ValueError("helper release origin mismatch")
    _standard_linux_script(root, public_base_url)
    standard = json.loads(_read_published(root, "linux-standard-onboarding.json", 8192))
    if standard["agent_public_key_b64"] != data["agent_public_key_b64"]:
        raise ValueError("Agent release pin mismatch")
    targets = data["helper_release_targets"]
    supported = {
        f"{arch}:{minor}"
        for arch in ("arm64", "x86_64")
        for minor in ("3.11", "3.12", "3.13")
    }
    if (
        not isinstance(targets, list)
        or not all(isinstance(target, str) for target in targets)
        or len(set(targets)) != len(targets)
        or not set(targets) <= supported
        or not {"arm64:3.12", "x86_64:3.12"} <= set(targets)
    ):
        raise ValueError("incomplete or invalid helper targets")
    for target in targets:
        arch, minor = target.split(":")
        if {f"arm64:{minor}", f"x86_64:{minor}"} - set(targets):
            raise ValueError(
                "both architectures required for each supported Python runtime"
            )
    public = Ed25519PublicKey.from_public_bytes(
        base64.b64decode(data["helper_public_key_b64"], validate=True)
    )
    version = data["helper_release_version"]
    urls = {}
    for target in sorted(targets):
        arch, minor = target.split(":")
        scope = f"v{version}-linux-{arch}-py{minor.replace('.', '')}"
        directory = root / "helpers" / scope
        manifest = json.loads(
            _read_published(root, f"helpers/{scope}/manifest.signed.json", 1048576),
            object_pairs_hook=_unique_object,
        )
        if not isinstance(manifest, dict):
            raise TypeError("invalid helper manifest")
        public.verify(
            base64.b64decode(manifest["signature"], validate=True),
            json.dumps(
                {k: v for k, v in manifest.items() if k != "signature"},
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode(),
        )
        if (
            manifest.get("schema_version") != 1
            or manifest.get("product") != "commandcore-agent"
            or manifest.get("version") != version
            or manifest.get("python_minor") != minor
            or not re.fullmatch(
                r"[0-9a-f]{40}", str(manifest.get("source_commit_sha", ""))
            )
        ):
            raise ValueError("invalid helper release identity")
        items = manifest["artifacts"]
        if (
            not isinstance(items, list)
            or len(items) != 1
            or not isinstance(items[0], dict)
        ):
            raise ValueError("invalid helper artifact")
        item = items[0]
        bundle = f"commandcore-helper-linux-{arch}.tar.gz"
        if (
            item.get("filename") != bundle
            or item.get("architecture") != arch
            or item.get("platform") != "linux"
            or item.get("kind") != "privileged-helper"
        ):
            raise ValueError("wrong helper architecture")
        inventory = manifest["offline_wheelhouse"]
        if (
            inventory.get("schema_version") != 1
            or inventory.get("product") != "commandcore-helper-wheelhouse"
        ):
            raise ValueError("invalid signed wheelhouse")
        wheels = inventory["wheels"]
        if (
            not isinstance(wheels, list)
            or not 1 <= len(wheels) <= 128
            or not all(isinstance(w, dict) for w in wheels)
        ):
            raise ValueError("invalid wheel inventory")
        names = [w.get("name") for w in wheels]
        if not all(
            isinstance(n, str)
            and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,180}\.whl", n)
            and ".." not in n
            for n in names
        ):
            raise ValueError("invalid wheel name")
        if (
            len(set(names)) != len(names)
            or sum(
                bool(re.fullmatch(r"pip-[0-9][A-Za-z0-9_.+-]*-py3-none-any\.whl", n))
                for n in names
            )
            != 1
        ):
            raise ValueError("invalid wheelhouse inventory")
        for filename, entry, maximum in [
            (bundle, item, 134217728),
            *((w["name"], w, 67108864) for w in wheels),
        ]:
            path = directory / filename
            size = entry["size"]
            if (
                type(size) is not int
                or not 0 < size <= maximum
                or not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256", "")))
                or path.resolve() != path
                or not path.is_file()
                or path.stat().st_size != size
            ):
                raise ValueError("missing or invalid helper asset")
        urls[target] = f"{origin}/releases/helper/{scope}"
    return urls


def install_distribution_routes(
    app: FastAPI, directory: str, *, public_base_url: str = ""
) -> None:
    root = Path(directory).absolute() if directory else None

    def published(relative: str, media_type: str, immutable: bool = False):
        if root is None:
            raise HTTPException(404, "Distribution is not published")
        file = root / relative
        # No directory listings, arbitrary paths, or symlinks outside the feed.
        if file.resolve() != file or not file.is_file():
            raise HTTPException(404, "Release file is not published")
        return FileResponse(
            file,
            media_type=media_type,
            headers={
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "public, max-age=31536000, immutable"
                if immutable
                else "no-cache",
            },
        )

    @app.get("/install/linux", include_in_schema=False)
    @app.head("/install/linux", include_in_schema=False)
    def linux_installer():
        return published("linux.sh", "text/x-shellscript")

    @app.api_route(
        "/install/linux-standard-ready",
        methods=["GET", "HEAD"],
        include_in_schema=False,
    )
    def linux_standard_ready():
        try:
            if root is None:
                raise ValueError("unpublished")
            content = _standard_linux_script(root, public_base_url)
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            UnicodeError,
            InvalidSignature,
        ):
            raise HTTPException(503, "Signed Standard installer is not ready") from None
        return Response(
            content=content,
            media_type="text/x-shellscript",
            headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
        )

    def one_command_linux_script() -> str:
        # The published feed operator supplies *public*, out-of-band-reviewed
        # release pins. Never retrieve trust anchors from the helper artifact.
        if root is None:
            raise HTTPException(503, "Signed one-command installer is not published")
        settings = root / "linux-onboarding.json"
        script = root / "linux.sh"
        if any(f.resolve() != f or not f.is_file() for f in (settings, script)):
            raise HTTPException(503, "Signed one-command installer is not published")
        if settings.stat().st_size > 8192 or script.stat().st_size > 65536:
            raise HTTPException(503, "Invalid published onboarding assets")
        try:

            def unique_keys(pairs):
                values = {}
                for key, value in pairs:
                    if key in values:
                        raise ValueError("Duplicate onboarding field")
                    values[key] = value
                return values

            data = json.loads(settings.read_text(), object_pairs_hook=unique_keys)
            keys = {
                "schema_version",
                "server_url",
                "agent_public_key_b64",
                "helper_release_url",
                "helper_public_key_b64",
                "helper_release_version",
                "helper_bootstrap_url",
                "helper_bootstrap_sha256",
            }
            schema = data["schema_version"]
            if schema == 2:
                keys = (keys - {"helper_release_url"}) | {"helper_release_targets"}
            if set(data) != keys or schema not in (1, 2):
                raise ValueError("Wrong onboarding schema")
            for field in ("agent_public_key_b64", "helper_public_key_b64"):
                if len(base64.b64decode(data[field], validate=True)) != 32:
                    raise ValueError("Invalid Ed25519 public key")
            if not re.fullmatch(
                r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc[0-9]+)?", data["helper_release_version"]
            ):
                raise ValueError("Invalid helper release version")
            if not re.fullmatch(r"[a-f0-9]{64}", data["helper_bootstrap_sha256"]):
                raise ValueError("Invalid helper bootstrap digest")
            fields = ["server_url", "helper_bootstrap_url"]
            if schema == 1:
                fields.append("helper_release_url")
            for field in fields:
                url = urlsplit(data[field])
                if (
                    url.scheme != "https"
                    or not url.hostname
                    or url.username
                    or url.password
                    or url.query
                    or url.fragment
                    or any(ord(c) < 33 or ord(c) == 127 for c in data[field])
                ):
                    raise ValueError("Invalid onboarding HTTPS URL")
            if urlsplit(data["server_url"]).path not in ("", "/"):
                raise ValueError("Server URL must be an HTTPS origin")
            body = script.read_text()
            if (
                not body.startswith("#!/bin/sh\n")
                or "--prepare-full-control" not in body
            ):
                raise ValueError("Published installer cannot prepare the helper")
            urls = _helper_targets(root, data, public_base_url) if schema == 2 else {}
        except (
            OSError,
            UnicodeError,
            TypeError,
            KeyError,
            ValueError,
            base64.binascii.Error,
            InvalidSignature,
            AttributeError,
        ):
            raise HTTPException(
                503, "Signed one-command installer is not ready"
            ) from None
        exports = {
            "COMMANDCORE_RELEASE_PUBLIC_KEY_B64": data["agent_public_key_b64"],
            "COMMANDCORE_HELPER_RELEASE_PUBLIC_KEY_B64": data["helper_public_key_b64"],
            "COMMANDCORE_HELPER_RELEASE_VERSION": data["helper_release_version"],
            "COMMANDCORE_HELPER_BOOTSTRAP_URL": data["helper_bootstrap_url"],
            "COMMANDCORE_HELPER_BOOTSTRAP_SHA256": data["helper_bootstrap_sha256"],
        }
        prefix = "#!/bin/sh\n# Public, reviewed installation pins; never contains private keys.\n"
        for name, value in exports.items():
            prefix += f"export {name}={shlex.quote(value)}\n"
        if schema == 1:
            prefix += f"export COMMANDCORE_HELPER_RELEASE_URL={shlex.quote(data['helper_release_url'])}\n"
        else:
            prefix += 'cc_arch=$(uname -m) || exit 1\ncase "$cc_arch" in aarch64|arm64) cc_arch=arm64;; x86_64) ;; *) echo "Unsupported Linux architecture" >&2; exit 1;; esac\n'
            prefix += """cc_python=$(python3 -c 'import sys;print(f"{sys.version_info.major}.{sys.version_info.minor}")') || exit 1\n"""
            prefix += 'case "$cc_arch:$cc_python" in\n'
            for target, url in urls.items():
                prefix += f"  {shlex.quote(target)}) export COMMANDCORE_HELPER_RELEASE_URL={shlex.quote(url)};;\n"
            prefix += '  *) echo "No signed Full Control helper for this Python runtime" >&2; exit 1;;\nesac\n'
        prefix += f"set -- --server {shlex.quote(data['server_url'])} --prepare-full-control\n"
        return prefix + body

    @app.api_route(
        "/install/linux-ready", methods=["GET", "HEAD"], include_in_schema=False
    )
    def linux_ready():
        content = one_command_linux_script()
        return Response(
            content=content,
            media_type="text/x-shellscript",
            headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
        )

    @app.get("/install/uninstall-linux", include_in_schema=False)
    @app.head("/install/uninstall-linux", include_in_schema=False)
    def linux_uninstaller():
        return published("uninstall-linux.sh", "text/x-shellscript")

    @app.get("/install/windows", include_in_schema=False)
    @app.head("/install/windows", include_in_schema=False)
    def windows_installer():
        return published("windows.ps1", "text/plain")

    @app.api_route(
        "/install/windows-ready", methods=["GET", "HEAD"], include_in_schema=False
    )
    def windows_ready():
        try:
            if root is None:
                raise ValueError("unpublished")
            content = _windows_ready_script(root, public_base_url)
        except (
            OSError,
            UnicodeError,
            TypeError,
            KeyError,
            ValueError,
            InvalidSignature,
            AttributeError,
            IndexError,
        ):
            raise HTTPException(503, "Signed Windows installer is not ready") from None
        return Response(
            content=content,
            media_type="text/plain",
            headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
        )

    @app.get("/install/uninstall-windows", include_in_schema=False)
    @app.head("/install/uninstall-windows", include_in_schema=False)
    def windows_uninstaller():
        return published("uninstall-windows.ps1", "text/plain")

    @app.get("/releases/agent/manifest.json", include_in_schema=False)
    @app.head("/releases/agent/manifest.json", include_in_schema=False)
    def current_manifest():
        return published("manifest.json", "application/json")

    @app.get("/releases/agent/{version}/{filename}", include_in_schema=False)
    @app.head("/releases/agent/{version}/{filename}", include_in_schema=False)
    def version_file(version: str, filename: str):
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", version):
            raise HTTPException(404, "Unknown release")
        if filename == "manifest.json":
            return published(f"{version}/manifest.json", "application/json", True)
        if filename == "linux.sh":
            return published(f"{version}/linux.sh", "text/x-shellscript", True)
        if filename not in {
            "commandcore-agent-linux-x86_64",
            "commandcore-agent-linux-arm64",
            "commandcore-agent-windows-x86_64.exe",
        }:
            raise HTTPException(404, "Unknown artifact")
        return published(f"{version}/{filename}", "application/octet-stream", True)

    @app.api_route(
        "/releases/helper/{release_id}/{filename}",
        methods=["GET", "HEAD"],
        include_in_schema=False,
    )
    def helper_release_file(release_id: str, filename: str):
        # Immutable, architecture- and Python-specific releases. A caller
        # cannot request secret files or arbitrary paths from the feed.
        scope = re.fullmatch(
            r"v[0-9]+\.[0-9]+\.[0-9]+(?:-rc[0-9]+)?-linux-(x86_64|arm64)-py3(11|12|13)",
            release_id,
        )
        if scope is None:
            raise HTTPException(404, "Unknown signed helper release")
        arch = scope.group(1)
        if filename == "manifest.signed.json":
            media = "application/json"
        elif filename == f"commandcore-helper-linux-{arch}.tar.gz" or (
            re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,180}\.whl", filename)
            and ".." not in filename
        ):
            media = "application/octet-stream"
        else:
            raise HTTPException(404, "Unknown signed helper artifact")
        return published(f"helpers/{release_id}/{filename}", media, True)
