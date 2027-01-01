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


# The downloaded installer owns prerequisite handling. Never consume the
# piped script as apt's stdin; package changes require local terminal consent.
_LINUX_PREREQUISITES = r"""
cc_require_prerequisites() {
    set --
    for cc_tool in curl python3 openssl; do
        if ! command -v "$cc_tool" >/dev/null 2>&1; then
            set -- "$@" "$cc_tool"
        fi
    done
    [ "$#" -gt 0 ] || return 0
    if ! command -v apt-get >/dev/null 2>&1 || ! command -v sudo >/dev/null 2>&1 ||
       ! (exec </dev/tty) 2>/dev/null; then
        echo "Install curl, python3 and openssl with your distribution package manager, then rerun." >&2
        return 1
    fi
    echo "Missing installation prerequisites: $*"
    sudo apt-get update </dev/tty && sudo apt-get install "$@" </dev/tty || return 1
    for cc_tool in curl python3 openssl; do
        command -v "$cc_tool" >/dev/null 2>&1 || {
            echo "Required tool still unavailable: $cc_tool" >&2
            return 1
        }
    done
}
cc_require_prerequisites || exit 1
"""


# The independently signed helper's root-side verifier uses these Python
# modules before creating its offline venv. Standard enrollment does not.
_LINUX_FULL_CONTROL_PREREQUISITES = r"""
cc_require_full_control_prerequisites() {
    set --
    python3 -I -c 'from packaging.requirements import Requirement; from packaging.utils import canonicalize_name, parse_wheel_filename' >/dev/null 2>&1 || set -- "$@" python3-packaging
    python3 -I -c 'from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey' >/dev/null 2>&1 || set -- "$@" python3-cryptography
    [ "$#" -gt 0 ] || return 0
    if ! command -v apt-get >/dev/null 2>&1 || ! command -v sudo >/dev/null 2>&1 ||
       ! (exec </dev/tty) 2>/dev/null; then
        echo "Full Control requires the packaging and cryptography modules for your system Python. Install the missing modules using your distribution package manager, then rerun." >&2
        return 1
    fi
    echo "Missing Full Control Python prerequisites: $*"
    sudo apt-get update </dev/tty && sudo apt-get install "$@" </dev/tty || return 1
    python3 -I -c 'from packaging.requirements import Requirement; from packaging.utils import canonicalize_name, parse_wheel_filename; from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey' >/dev/null 2>&1 || {
        echo "Full Control Python prerequisites are still unavailable for the selected interpreter. Use a supported system Python and rerun." >&2
        return 1
    }
}
cc_require_full_control_prerequisites || exit 1
"""


# The helper verifier intentionally uses root umask 077 for its runtime.
# A fresh machine's shared local policy directory instead needs traversal
# by the nonroot Agent. Create only that new directory with its intended
# mode, never chmod an existing policy, secret or runtime.
_LINUX_FULL_CONTROL_POLICY_DIRECTORY = r"""
cc_prepare_full_control_policy_directory() {
    cc_policy_dir=/etc/commandcore
    if [ -L "$cc_policy_dir" ] || { [ -e "$cc_policy_dir" ] && [ ! -d "$cc_policy_dir" ]; }; then
        echo "Unsafe existing CommandCore policy directory; no changes made." >&2
        return 1
    fi
    if [ ! -d "$cc_policy_dir" ]; then
        if ! command -v sudo >/dev/null 2>&1 || ! (exec </dev/tty) 2>/dev/null; then
            echo "Local administrator approval is required to prepare the Full Control policy directory." >&2
            return 1
        fi
        echo "Preparing the root-owned local policy directory for Full Control."
        sudo -- /usr/bin/mkdir -m 0755 -- "$cc_policy_dir" </dev/tty || return 1
    fi
    if [ ! -x "$cc_policy_dir" ]; then
        echo "The existing CommandCore policy directory is not accessible to this user. Local administrator review is required; no permissions were changed." >&2
        return 1
    fi
}
cc_prepare_full_control_policy_directory || exit 1
"""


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
        "x86_64": "commandcore-agent-linux-x86_64",
        "arm64": "commandcore-agent-linux-arm64",
    }
    artifacts = manifest["artifacts"]
    if not isinstance(artifacts, list) or len(artifacts) != 2:
        raise ValueError("both native Linux architectures required")
    seen = set()
    for item in artifacts:
        if not isinstance(item, dict) or not isinstance(item.get("architecture"), str):
            raise TypeError("invalid artifact")
        arch = item["architecture"]
        if arch in seen or arch not in names:
            raise ValueError("duplicate or unsupported architecture")
        seen.add(arch)
        name = names[arch]
        relative = f"{version}/{name}"
        file = root / relative
        size = item["size"]
        if (
            item.get("filename") != name
            or item.get("platform") != "linux"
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
    return (
        "#!/bin/sh\n# Reviewed Standard-only installation pins.\n"
        + _LINUX_PREREQUISITES
        + "export COMMANDCORE_RELEASE_PUBLIC_KEY_B64="
        + shlex.quote(config["agent_public_key_b64"])
        + "\n"
        + "set -- --server "
        + shlex.quote(origin)
        + ' --no-full-control-preparation "$@"\n'
        + body
    )


def _standard_windows_script(root: Path, public_base_url: str) -> str:
    """Serve only a reviewed Windows Standard release, independently of Linux.

    Publication is an operator decision after real interactive VM acceptance.
    This gate checks exact reviewed public pins; a CI artifact alone is not
    acceptance. The installer verifies the downloaded executable again.
    """
    config = json.loads(
        _read_published(root, "windows-standard-onboarding.json", 8192),
        object_pairs_hook=_unique_object,
    )
    if (
        not isinstance(config, dict)
        or set(config)
        != {
            "schema_version",
            "server_url",
            "version",
            "source_commit_sha",
            "agent_public_key_b64",
            "installer_sha256",
            "manifest_sha256",
            "acceptance_evidence_sha256",
        }
        or type(config["schema_version"]) is not int
        or config["schema_version"] != 1
    ):
        raise ValueError("invalid Windows onboarding pins")
    origin = config["server_url"]
    parsed = urlsplit(origin)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
        or parsed.path
        or parsed.query
        or parsed.fragment
        or any(ord(c) <= 32 or ord(c) == 127 for c in origin)
        or origin != public_base_url.rstrip("/")
    ):
        raise ValueError("Windows release origin mismatch")
    version = config["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc[0-9]+)?", version):
        raise ValueError("invalid Windows version")
    if not re.fullmatch(r"[a-f0-9]{40}", config["source_commit_sha"]):
        raise ValueError("invalid reviewed source")
    for field in ("installer_sha256", "manifest_sha256", "acceptance_evidence_sha256"):
        if not re.fullmatch(r"[a-f0-9]{64}", config[field]):
            raise ValueError("invalid Windows release digest")
    evidence = _read_published(root, "windows-standard-acceptance.json", 65536)
    if hashlib.sha256(evidence).hexdigest() != config["acceptance_evidence_sha256"]:
        raise ValueError("Windows acceptance record pin mismatch")
    record = json.loads(evidence, object_pairs_hook=_unique_object)
    if record != {
        "schema_version": 1,
        "status": "accepted",
        "platform": "windows",
        "architecture": "x86_64",
        "permission_ceiling": "STANDARD",
        "version": version,
        "source_commit_sha": config["source_commit_sha"],
        "manifest_sha256": config["manifest_sha256"],
        "installer_sha256": config["installer_sha256"],
        "checks": [
            "interactive_install",
            "enrollment",
            "logon_startup",
            "reconnect",
            "signed_update",
            "rollback",
            "uninstall",
        ],
    }:
        raise ValueError("Windows interactive acceptance record required")
    public = base64.b64decode(config["agent_public_key_b64"], validate=True)
    if len(public) != 32:
        raise ValueError("invalid Windows release key")
    raw = _read_published(root, f"windows/{version}/manifest.json", 1048576)
    if hashlib.sha256(raw).hexdigest() != config["manifest_sha256"]:
        raise ValueError("Windows manifest pin mismatch")
    manifest = json.loads(raw, object_pairs_hook=_unique_object)
    if (
        manifest.get("schema_version") != 1
        or manifest.get("product") != "commandcore-agent"
        or manifest.get("version") != version
        or manifest.get("source_commit_sha") != config["source_commit_sha"]
        or manifest.get("signing_key_id") != hashlib.sha256(public).hexdigest()[:16]
    ):
        raise ValueError("invalid Windows release identity")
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
    artifacts = manifest["artifacts"]
    if not isinstance(artifacts, list) or len(artifacts) != 1:
        raise ValueError("separate Windows-only manifest required")
    item = artifacts[0]
    name = "commandcore-agent-windows-x86_64.exe"
    relative = f"{version}/{name}"
    artifact_url = f"{origin}/releases/windows-agent/{relative}"
    artifact = root / "windows" / relative
    if (
        item.get("platform") != "windows"
        or item.get("architecture") != "x86_64"
        or item.get("kind") != "executable"
        or item.get("filename") != name
        or item.get("implementation", "rust") != "rust"
        or item.get("url") != artifact_url
        or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"])
        or type(item["size"]) is not int
        or not 0 < item["size"] <= 134217728
        or artifact.resolve() != artifact
        or not artifact.is_file()
        or artifact.stat().st_size != item["size"]
    ):
        raise ValueError("invalid or missing Windows executable")
    digest = hashlib.sha256()
    count = 0
    with artifact.open("rb") as stream:
        while chunk := stream.read(1048576):
            count += len(chunk)
            if count > item["size"]:
                raise ValueError("Windows executable size changed")
            digest.update(chunk)
    if count != item["size"] or digest.hexdigest() != item["sha256"]:
        raise ValueError("Windows executable pin mismatch")
    script = _read_published(root, "windows.ps1", 65536)
    if hashlib.sha256(script).hexdigest() != config["installer_sha256"]:
        raise ValueError("Windows installer pin mismatch")
    body = script.decode("utf-8")
    manifest_url = f"{origin}/releases/windows-agent/{version}/manifest.json"
    pins = (
        f"[string]$Server = '{origin}'",
        f"[string]$ManifestUrl = '{manifest_url}'",
        f"[string]$ReleasePublicKey = '{config['agent_public_key_b64']}'",
        f"[string]$VerifierUrl = '{artifact_url}'",
        f"[string]$VerifierSha256 = '{item['sha256']}'",
    )
    if "__COMMANDCORE_" in body.replace("StartsWith('__COMMANDCORE_')", "") or any(
        body.count(pin) != 1 for pin in pins
    ):
        raise ValueError("unpackaged Windows installer")
    return body


HELPER_PYTHON_MINORS = ("3.11", "3.12", "3.13", "3.14")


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
        for minor in HELPER_PYTHON_MINORS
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


def resolve_published_update_feed(
    directory: str,
    public_base_url: str,
    *,
    platform: str = "linux",
) -> tuple[str, str] | None:
    """Return (version, manifest_url) for a verified, same-origin published Agent feed."""
    if not directory or not public_base_url:
        return None
    root = Path(directory).resolve()
    if not root.is_dir():
        return None
    origin = public_base_url.rstrip("/")
    try:
        if (platform or "").strip().lower() == "windows":
            _standard_windows_script(root, origin)
            cfg = json.loads(
                _read_published(root, "windows-standard-onboarding.json", 65536).decode(
                    "utf-8"
                )
            )
            version = str(cfg.get("version") or "").strip()
            if not version:
                return None
            return version, f"{origin}/releases/windows-agent/{version}/manifest.json"
        _standard_linux_script(root, origin)
        manifest = json.loads(
            _read_published(root, "manifest.json", 1048576).decode("utf-8")
        )
        version = str(manifest.get("version") or "").strip()
        if not version:
            return None
        return version, f"{origin}/releases/agent/manifest.json"
    except Exception:
        return None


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
        prefix = (
            "#!/bin/sh\n# Public, reviewed installation pins; never contains private keys.\n"
            + _LINUX_PREREQUISITES
        )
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
            standard_url = shlex.quote(
                data["server_url"].rstrip("/") + "/install/linux-standard-ready"
            )
            standard_command = f'u={standard_url}; if command -v curl >/dev/null; then curl -fsSL "$u"; else wget -qO- "$u"; fi | bash'
            fallback = shlex.quote(
                f"bash -o pipefail -c {shlex.quote(standard_command)}"
            )
            prefix += (
                '  *) printf "%s\\n" "No signed Full Control helper for $cc_arch / Python $cc_python." >&2; '
                'echo "Full Control was not installed. To enroll with signed Standard access, run:" >&2; '
                f"printf '%s\\n' {fallback} >&2; exit 1;;\n"
                "esac\n"
            )
        prefix += _LINUX_FULL_CONTROL_PREREQUISITES
        prefix += _LINUX_FULL_CONTROL_POLICY_DIRECTORY
        prefix += f'set -- --server {shlex.quote(data["server_url"])} --prepare-full-control "$@"\n'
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

    # Legacy installer URL must use the same reviewed readiness gate.
    @app.api_route("/install/windows", methods=["GET", "HEAD"], include_in_schema=False)
    @app.api_route(
        "/install/windows-standard-ready",
        methods=["GET", "HEAD"],
        include_in_schema=False,
    )
    def windows_standard_ready():
        try:
            if root is None:
                raise ValueError("unpublished")
            content = _standard_windows_script(root, public_base_url)
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            UnicodeError,
            InvalidSignature,
        ):
            raise HTTPException(
                503, "Signed Windows Standard installer is not ready"
            ) from None
        return Response(
            content=content,
            media_type="text/plain",
            headers={
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
                "Content-Disposition": 'attachment; filename="commandcore-install.ps1"',
            },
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
        "/releases/windows-agent/{version}/{filename}",
        methods=["GET", "HEAD"],
        include_in_schema=False,
    )
    def windows_version_file(version: str, filename: str):
        # Independent immutable platform namespace: a Windows manifest must
        # never replace the same-version Linux manifest.
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc[0-9]+)?", version):
            raise HTTPException(404, "Unknown Windows release")
        if filename == "manifest.json":
            media = "application/json"
        elif filename == "commandcore-agent-windows-x86_64.exe":
            media = "application/octet-stream"
        else:
            raise HTTPException(404, "Unknown Windows artifact")
        return published(f"windows/{version}/{filename}", media, True)

    @app.api_route(
        "/releases/helper/{release_id}/{filename}",
        methods=["GET", "HEAD"],
        include_in_schema=False,
    )
    def helper_release_file(release_id: str, filename: str):
        # Immutable, architecture- and Python-specific releases. A caller
        # cannot request secret files or arbitrary paths from the feed.
        scope = re.fullmatch(
            r"v[0-9]+\.[0-9]+\.[0-9]+(?:-rc[0-9]+)?-linux-(x86_64|arm64)-py("
            + "|".join(minor.replace(".", "") for minor in HELPER_PYTHON_MINORS)
            + ")",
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
