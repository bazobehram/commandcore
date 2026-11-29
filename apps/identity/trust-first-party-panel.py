"""Grant consent bypass only to the audited, same-origin CommandCore web panel.

Never trust a discovered external OAuth client (including the ChatGPT/CIMD
client), and never change device grants. This is an owner-operated, backup-first
change to the existing Better Auth client registration, not a signup setting.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
from pathlib import Path

PANEL_NAME = "CommandCore workspace"
PANEL_CALLBACK = "https://commandcore.app/auth/callback"
PANEL_SCOPES = {
    "openid",
    "profile",
    "email",
    "offline_access",
    "commandcore:read",
    "commandcore:standard",
    "commandcore:full",
}
PANEL_GRANTS = {"authorization_code", "refresh_token"}


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise ValueError(reason)


def required_client(conn: sqlite3.Connection, client_id: str) -> sqlite3.Row:
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM oauthClient WHERE clientId = ?", (client_id,)
    ).fetchall()
    require(len(rows) == 1, "panel registration must be unique and present")
    row = rows[0]
    require(row["name"] == PANEL_NAME, "unexpected client name")
    require(row["clientDiscoveryId"] is None, "CIMD clients cannot skip consent")
    require(row["userId"] is None, "user-owned clients cannot skip consent")
    require(row["disabled"] in (None, 0), "disabled client")
    require(row["skipConsent"] in (None, 0, 1), "unexpected skipConsent flag")
    require(row["applicationType"] == "web", "unexpected client application type")
    require(row["tokenEndpointAuthMethod"] == "none", "client auth method changed")
    require(not row["clientSecret"], "client unexpectedly has a secret")
    require(json.loads(row["redirectUris"]) == [PANEL_CALLBACK], "callback drift")
    require(set(json.loads(row["scopes"])) == PANEL_SCOPES, "scope drift")
    require(set(json.loads(row["grantTypes"])) == PANEL_GRANTS, "grant type drift")
    require(json.loads(row["responseTypes"]) == ["code"], "response type drift")
    # Existing public panel uses the provider's global PKCE enforcement; the
    # persisted requirePKCE field can be NULL for preexisting registrations.
    require(row["requirePKCE"] in (None, 1), "PKCE explicitly disabled")
    return row


def backup_sqlite(conn: sqlite3.Connection, destination: Path) -> str:
    require(not destination.exists(), "backup already exists")
    fd = os.open(
        destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600
    )
    os.close(fd)
    try:
        with sqlite3.connect(destination, timeout=15) as copy:
            conn.backup(copy, pages=128, sleep=0.05)
        with sqlite3.connect(
            f"file:{destination}?mode=ro&immutable=1", uri=True
        ) as copy:
            require(
                copy.execute("PRAGMA integrity_check").fetchone() == ("ok",),
                "backup failed integrity check",
            )
        with destination.open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        os.chmod(destination, 0o600)
        with destination.open("rb") as file:
            os.fsync(file.fileno())
        return digest
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def set_panel_trust(conn: sqlite3.Connection, client_id: str) -> int:
    """Validate again inside the write lock and update exactly one client."""
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = required_client(conn, client_id)
        if row["skipConsent"] == 1:
            conn.rollback()
            return 0
        count = conn.execute(
            "UPDATE oauthClient SET skipConsent = 1 WHERE clientId = ? AND (skipConsent IS NULL OR skipConsent = 0)",
            (client_id,),
        ).rowcount
        require(count == 1, "refused to change multiple OAuth clients")
        conn.commit()
        return count
    except BaseException:
        conn.rollback()
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--state",
        type=Path,
        required=True,
        help="Existing Better Auth private state directory",
    )
    parser.add_argument(
        "--backup",
        type=Path,
        required=True,
        help="Unique, root-only SQLite backup path",
    )
    parser.add_argument(
        "--apply", action="store_true", help="Explicitly approve one-client change"
    )
    args = parser.parse_args()
    require(os.geteuid() == 0, "run as the Netti operator (root)")
    state = args.state.resolve(strict=True)
    require(
        str(state)
        in {
            "/var/lib/private/commandcore-identity-candidate",
            "/var/lib/commandcore-identity-candidate",
        },
        "refuse to mutate a different service's state",
    )
    require(not state.is_symlink(), "identity state must not be a symlink")
    client_file = state / "panel-client-id"
    database = state / "identity.sqlite3"
    require(client_file.is_file() and database.is_file(), "identity files missing")
    require(client_file.stat().st_mode & 0o077 == 0, "panel client file is not private")
    client_id = client_file.read_text().strip()
    require(10 <= len(client_id) <= 256 and client_id.isascii(), "invalid client ID")
    with sqlite3.connect(database, timeout=12) as conn:
        row = required_client(conn, client_id)
        print(
            "FIRST_PARTY_PANEL_VALIDATED",
            "already_trusted" if row["skipConsent"] == 1 else "consent_required",
        )
        print(
            "EXTERNAL_CLIENTS_UNTOUCHED",
            conn.execute(
                "SELECT COUNT(*) FROM oauthClient WHERE clientId != ?", (client_id,)
            ).fetchone()[0],
        )
        if not args.apply:
            print("REVIEW_ONLY_NOT_APPLIED")
            return
        require(row["skipConsent"] != 1, "already trusted; refusing redundant backup")
        require(args.backup.parent.is_dir(), "existing backup directory required")
        require(
            args.backup.parent.stat().st_mode & 0o077 == 0,
            "backup directory must be root-only",
        )
        digest = backup_sqlite(conn, args.backup)
        print("INDEPENDENT_SQLITE_BACKUP_VERIFIED", digest)
        changed = set_panel_trust(conn, client_id)
        require(changed == 1, "unexpected update count")
        require(
            required_client(conn, client_id)["skipConsent"] == 1,
            "consent bypass not persisted",
        )
        require(
            conn.execute("PRAGMA quick_check").fetchone() == ("ok",),
            "identity DB integrity changed",
        )
        print("FIRST_PARTY_PANEL_CONSENT_BYPASS_APPLIED")
        print("NO_ACCOUNT_SCOPES_OR_DEVICE_GRANTS_CHANGED")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, sqlite3.Error) as error:
        print(
            "FIRST_PARTY_PANEL_TRUST_BLOCKED",
            type(error).__name__,
            str(error),
            file=sys.stderr,
        )
        raise SystemExit(2)
