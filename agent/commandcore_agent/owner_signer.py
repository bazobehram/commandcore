"""Local interactive owner approval CLI, not a controller service.

Run on an independently controlled POSIX workstation. A terminal is not
proof of human identity; never expose this command to the remote Agent.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import stat
import sys
import time
import uuid
import warnings
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .owner_job import (
    DOMAIN,
    MAX_LIFETIME,
    MAX_PAYLOAD,
    _parse_integer,
    _reject_number,
    _unique,
    _validate_json,
    validate_job_payload,
)

PILOT_TOOLS = {"fs.read", "fs.write", "shell.exec", "process.start"}


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _protected_parent(path: Path) -> Path:
    if os.name != "posix":
        raise ValueError("local signer requires POSIX file ownership")
    path = path.absolute()
    if path.parent.resolve(strict=True) != path.parent:
        raise ValueError("symlinked or noncanonical directory")
    for directory in (path.parent, *path.parent.parents):
        info = directory.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid not in {0, os.getuid()}
            or (
                info.st_mode & 0o022
                and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX)
            )
        ):
            raise ValueError("untrusted local directory")
    return path


def _read_file(path: Path, maximum: int, *, private=False) -> bytes:
    path = _protected_parent(path) if private else path.absolute()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise ValueError("invalid local file")
        if private and (
            info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1
        ):
            raise ValueError("key file must be private and owner-controlled")
        with os.fdopen(fd, "rb", closefd=False) as f:
            data = f.read(maximum + 1)
        if len(data) > maximum:
            raise ValueError("local file too large")
        return data
    finally:
        os.close(fd)


def _write_new(path: Path, data: bytes) -> None:
    path = _protected_parent(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _tty() -> None:
    if os.name != "posix" or not all(os.isatty(i) for i in (0, 1, 2)):
        raise ValueError("independently controlled local interactive terminal required")


def _password(prompt: str) -> bytes:
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        password = getpass.getpass(prompt).encode("utf-8")
    if not password:
        raise ValueError("empty passphrase")
    return password


def create_key(path: Path) -> str:
    """Generate only after a local human confirmation; no key export."""
    _tty()
    path = _protected_parent(path)
    if path.exists() or path.is_symlink():
        raise FileExistsError("key already exists")
    if input("Create a new independent owner key? Type CREATE: ") != "CREATE":
        raise ValueError("key creation declined")
    password = _password("New key passphrase: ")
    if len(password) < 12 or password != _password("Repeat passphrase: "):
        raise ValueError("passphrase mismatch or too short")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password),
    )
    _write_new(path, pem)
    return _b64(key.public_key().public_bytes_raw())


def prepare_job(raw: bytes, *, device_id: str, audience: str, now: int) -> dict:
    """Construct a new job from an untrusted operation request, no signing."""
    if len(raw) > MAX_PAYLOAD:
        raise ValueError("request too large")
    if str(uuid.UUID(device_id)) != device_id or uuid.UUID(device_id).version != 4:
        raise ValueError("canonical device UUIDv4 required")
    url = urlsplit(audience)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username
        or url.password
        or url.path
        or url.query
        or url.fragment
        or audience != f"https://{url.netloc}"
    ):
        raise ValueError("explicit HTTPS controller origin required")
    request = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_unique,
        parse_int=_parse_integer,
        parse_float=_reject_number,
        parse_constant=_reject_number,
    )
    _validate_json(request)
    if not isinstance(request, dict) or set(request) != {"tool", "arguments"}:
        raise ValueError("request must contain only tool and arguments")
    tool, args = request["tool"], request["arguments"]
    if (
        not isinstance(tool, str)
        or tool not in PILOT_TOOLS
        or not isinstance(args, dict)
    ):
        raise ValueError("unsupported pilot operation")
    if set(args) & {"device_id", "selection_id", "owner_job"}:
        raise ValueError("nested routing fields not permitted")
    if tool == "shell.exec" and (
        type(args.get("timeout_ms")) is not int
        or not 100 <= args["timeout_ms"] <= 10000
    ):
        raise ValueError("shell timeout must be explicit and bounded")
    if "timeout_ms" in args and (
        type(args["timeout_ms"]) is not int or not 100 <= args["timeout_ms"] <= 3600000
    ):
        raise ValueError("invalid timeout")
    return {
        "version": 1,
        "device_id": device_id,
        "audience": audience,
        "execution_id": str(uuid.uuid4()),
        "nonce": os.urandom(32).hex(),
        "issued_at": now,
        "expires_at": now + MAX_LIFETIME,
        "profile": "FULL_CONTROL",
        "tool": tool,
        "arguments": args,
    }


def prepare_proposal_job(
    raw: bytes, *, device_id: str, audience: str, now: int
) -> dict:
    """Turn a queued disposable proposal into one independently reviewable job.

    The trusted recipient is supplied independently, never taken from the
    untrusted proposal. The queue identity is bound into the signed payload.
    """
    if len(raw) > MAX_PAYLOAD:
        raise ValueError("proposal too large")
    proposal = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_unique,
        parse_int=_parse_integer,
        parse_float=_reject_number,
        parse_constant=_reject_number,
    )
    _validate_json(proposal)
    fields = {
        "execution_id",
        "device_id",
        "audience",
        "tool",
        "arguments",
        "proposal_expires_at",
    }
    if not isinstance(proposal, dict) or set(proposal) != fields:
        raise ValueError("invalid queued proposal")
    if (
        proposal["device_id"] != device_id
        or proposal["audience"] != audience
        or proposal["tool"] != "shell.exec"
    ):
        raise ValueError("proposal recipient or operation mismatch")
    execution_id = proposal["execution_id"]
    if (
        not isinstance(execution_id, str)
        or str(uuid.UUID(execution_id)) != execution_id
        or uuid.UUID(execution_id).version != 4
    ):
        raise ValueError("invalid queued execution identity")
    expiry = proposal["proposal_expires_at"]
    if type(expiry) is not int or not now < expiry <= now + 300:
        raise ValueError("proposal expired or invalid lifetime")
    args = proposal["arguments"]
    if (
        not isinstance(args, dict)
        or not {"command", "timeout_ms"} <= set(args)
        or set(args) - {"command", "timeout_ms", "cwd"}
    ):
        raise ValueError("unsupported queued shell arguments")
    command = args["command"]
    if (
        not isinstance(command, str)
        or not command.strip()
        or "\0" in command
        or len(command.encode("utf-8", errors="strict")) > 8192
    ):
        raise ValueError("invalid queued shell command")
    if "cwd" in args and (
        not isinstance(args["cwd"], str)
        or not args["cwd"].startswith("/")
        or "\0" in args["cwd"]
        or len(args["cwd"].encode("utf-8", errors="strict")) > 4096
    ):
        raise ValueError("invalid queued working directory")
    request = json.dumps(
        {"tool": "shell.exec", "arguments": args}, ensure_ascii=True
    ).encode("ascii")
    job = prepare_job(request, device_id=device_id, audience=audience, now=now)
    job["execution_id"] = execution_id
    job["expires_at"] = min(job["expires_at"], expiry)
    return job


def approve(
    key_path: Path,
    request_path: Path,
    output_path: Path,
    *,
    device_id: str,
    audience: str,
    queued_proposal: bool = False,
) -> None:
    _tty()
    output_path = _protected_parent(output_path)
    if output_path.exists() or output_path.is_symlink():
        raise FileExistsError("output already exists")
    # Read exact immutable bytes once. Never execute a proposal or trust
    # controller-provided HTML, escape sequences, signing parameters or key.
    raw = _read_file(request_path, MAX_PAYLOAD)
    pem = _read_file(key_path, 16384, private=True)
    if not pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
        raise ValueError("encrypted PKCS8 owner key required")
    key = serialization.load_pem_private_key(
        pem, password=_password("Owner key passphrase: ")
    )
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Ed25519 owner key required")
    prepare = prepare_proposal_job if queued_proposal else prepare_job
    job = prepare(raw, device_id=device_id, audience=audience, now=int(time.time()))
    # ASCII escaped, no terminal control sequences or bidi rendering tricks.
    # This exact byte sequence, including every argument, is shown and signed.
    payload = json.dumps(job, ensure_ascii=True, indent=2, sort_keys=True).encode(
        "ascii"
    )
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("signed payload too large")
    validate_job_payload(
        payload,
        device_id=device_id,
        audience=audience,
        now=int(time.time()),
        maximum_profile="FULL_CONTROL",
    )
    print("ROOT-EQUIVALENT OPERATION. Review every field. This is not a sandbox.")
    print(payload.decode("ascii"))
    challenge = "APPROVE " + job["execution_id"]
    if input(f"To sign this exact operation, type {challenge}: ") != challenge:
        raise ValueError("approval declined")
    validate_job_payload(
        payload,
        device_id=device_id,
        audience=audience,
        now=int(time.time()),
        maximum_profile="FULL_CONTROL",
    )
    envelope = {
        "payload_b64": _b64(payload),
        "signature_b64": _b64(key.sign(DOMAIN + payload)),
    }
    _write_new(output_path, json.dumps(envelope).encode("ascii") + b"\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    init = commands.add_parser("init")
    init.add_argument("--key", type=Path, required=True)
    sign = commands.add_parser("sign")
    for name in ("key", "output"):
        sign.add_argument("--" + name, type=Path, required=True)
    proposal_input = sign.add_mutually_exclusive_group(required=True)
    proposal_input.add_argument("--request", type=Path)
    proposal_input.add_argument("--proposal", type=Path)
    sign.add_argument("--device-id", required=True)
    sign.add_argument("--audience", required=True)
    args = parser.parse_args()
    try:
        if args.action == "init":
            print("Public key (base64):", create_key(args.key))
        else:
            approve(
                args.key,
                args.proposal or args.request,
                args.output,
                device_id=args.device_id,
                audience=args.audience,
                queued_proposal=args.proposal is not None,
            )
            print("Signed envelope written locally; do not log or post it publicly.")
        return 0
    except (
        ValueError,
        OSError,
        TypeError,
        RecursionError,
        EOFError,
        KeyboardInterrupt,
        getpass.GetPassWarning,
    ):
        print(
            "Owner signing did not complete. Inspect local output before any submission.",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
