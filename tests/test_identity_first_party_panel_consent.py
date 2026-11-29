"""Only the registered first-party panel may bypass OAuth consent."""

import importlib.util
import json
import sqlite3
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "trust_panel",
    ROOT / "apps/identity/trust-first-party-panel.py",
)
assert SPEC is not None and SPEC.loader is not None
trust = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(trust)


def make_database(path):
    conn = sqlite3.connect(path)
    conn.execute(
        """CREATE TABLE oauthClient (
        clientId TEXT PRIMARY KEY, name TEXT, skipConsent INTEGER,
        clientDiscoveryId TEXT, userId TEXT, disabled INTEGER,
        applicationType TEXT, tokenEndpointAuthMethod TEXT,
        clientSecret TEXT, redirectUris TEXT, scopes TEXT,
        grantTypes TEXT, responseTypes TEXT, requirePKCE INTEGER
        )"""
    )
    own = (
        "trusted-panel-test",
        trust.PANEL_NAME,
        None,
        None,
        None,
        0,
        "web",
        "none",
        None,
        json.dumps([trust.PANEL_CALLBACK]),
        json.dumps(sorted(trust.PANEL_SCOPES)),
        json.dumps(sorted(trust.PANEL_GRANTS)),
        json.dumps(["code"]),
        None,
    )
    other = (
        "external-client",
        "Third-party application",
        0,
        "https://chatgpt.com/oauth/client.json",
        None,
        0,
        "web",
        "none",
        None,
        json.dumps(["https://external.invalid/callback"]),
        json.dumps(["commandcore:read"]),
        json.dumps(["authorization_code"]),
        json.dumps(["code"]),
        1,
    )
    conn.executemany(
        "INSERT INTO oauthClient VALUES (" + ",".join(["?"] * len(own)) + ")",
        [own, other],
    )
    conn.commit()
    return conn


def test_only_pinned_first_party_client_is_updated(tmp_path):
    with make_database(tmp_path / "auth.sqlite3") as db:
        trust.required_client(db, "trusted-panel-test")
        assert trust.set_panel_trust(db, "trusted-panel-test") == 1
        assert trust.required_client(db, "trusted-panel-test")["skipConsent"] == 1
        assert trust.set_panel_trust(db, "trusted-panel-test") == 0
        assert (
            db.execute(
                "SELECT skipConsent FROM oauthClient WHERE clientId='external-client'"
            ).fetchone()[0]
            == 0
        )
        with pytest.raises(ValueError):
            trust.required_client(db, "external-client")


@pytest.mark.parametrize(
    "field,value",
    [
        ("name", "Untrusted panel"),
        ("redirectUris", '["https://evil.example/callback"]'),
        ("clientDiscoveryId", "https://chatgpt.com/oauth/client.json"),
        ("requirePKCE", 0),
        ("clientSecret", "untrusted-secret"),
        ("tokenEndpointAuthMethod", "client_secret_post"),
        ("scopes", '["openid","commandcore:full"]'),
        ("disabled", 1),
    ],
)
def test_rejects_client_metadata_drift(tmp_path, field, value):
    with make_database(tmp_path / "auth.sqlite3") as db:
        db.execute(
            f"UPDATE oauthClient SET {field}=? WHERE clientId='trusted-panel-test'",
            (value,),
        )
        db.commit()
        with pytest.raises(ValueError):
            trust.set_panel_trust(db, "trusted-panel-test")
        assert (
            db.execute(
                "SELECT skipConsent FROM oauthClient WHERE clientId='trusted-panel-test'"
            ).fetchone()[0]
            is None
        )


def test_sqlite_backup_is_consistent_before_change(tmp_path):
    source = tmp_path / "auth.sqlite3"
    backup = tmp_path / "backup.sqlite3"
    with make_database(source) as db:
        digest = trust.backup_sqlite(db, backup)
        assert len(digest) == 64
        assert backup.stat().st_mode & 0o077 == 0
        assert trust.set_panel_trust(db, "trusted-panel-test") == 1
        with sqlite3.connect(backup) as previous:
            assert previous.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            assert (
                previous.execute(
                    "SELECT skipConsent FROM oauthClient WHERE clientId='trusted-panel-test'"
                ).fetchone()[0]
                is None
            )
