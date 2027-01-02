import base64
import json
import sqlite3
import time
import uuid
from dataclasses import replace

import pytest
from commandcore_server.config import Settings
from commandcore_server.models import Principal
from commandcore_server.owner_job_pilot import (
    handle_pilot,
    handle_temporary_proposal,
    validate_pilot,
)
from commandcore_server.owner_job_proposals import OwnerJobProposals
from commandcore_server.owner_job_durable import SQLiteOwnerJobProposals
from commandcore_server.tools import ToolError
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

DEVICE = "12345678-1234-4234-8234-123456789abc"
ISSUER = "https://auth.fixture.invalid/"
AUDIENCE = "https://fixture.invalid"


@pytest.fixture
def settings():
    return Settings(
        api_token="x" * 32,
        panel_session_secret="y" * 32,
        oauth_enabled=True,
        oauth_issuer=ISSUER,
        public_base_url=AUDIENCE,
        public_bootstrap_enabled=False,
        private_owner_subject="",
        owner_job_pilot_enabled=True,
        owner_job_pilot_device_id=DEVICE,
        owner_job_pilot_subject="alice",
        owner_job_pilot_client_id="independent-fixture",
        owner_job_temporary_requester_client_id="requester-fixture",
    )


def envelope(**overrides):
    now = int(time.time())
    job = {
        "version": 1,
        "device_id": DEVICE,
        "audience": AUDIENCE,
        "execution_id": str(uuid.uuid4()),
        "nonce": "a" * 64,
        "issued_at": now,
        "expires_at": now + 60,
        "profile": "FULL_CONTROL",
        "tool": "fs.read",
        "arguments": {"path": "/fixture"},
    }
    job.update(overrides)
    return {
        "payload_b64": base64.b64encode(json.dumps(job).encode()).decode(),
        "signature_b64": base64.b64encode(bytes(64)).decode(),
    }


def setup(settings, *, fail=False, proposals=None):
    calls = []
    app = FastAPI()
    proposals = proposals if proposals is not None else OwnerJobProposals()

    def authenticate(token):
        subject, client, scope, kind = {
            "good": (
                "alice",
                "independent-fixture",
                "commandcore:owner-approval"
                if settings.owner_job_temporary_pilot_enabled
                else "commandcore:full",
                "oauth2",
            ),
            "overbroad": ("alice", "independent-fixture", "commandcore:full", "oauth2"),
            "mixed": (
                "alice",
                "independent-fixture",
                ("commandcore:owner-approval", "commandcore:full"),
                "oauth2",
            ),
            "requester": (
                "alice",
                "requester-fixture",
                "commandcore:standard",
                "oauth2",
            ),
            "foreign-requester": (
                "bob",
                "requester-fixture",
                "commandcore:standard",
                "oauth2",
            ),
            "foreign": ("bob", "independent-fixture", "commandcore:full", "oauth2"),
            "read": ("alice", "independent-fixture", "commandcore:read", "oauth2"),
            "wrong-client": ("alice", "other-client", "commandcore:full", "oauth2"),
            "bootstrap": (
                "alice",
                "independent-fixture",
                "commandcore:full",
                "bootstrap-bearer",
            ),
        }.get(token, ("", "", "", ""))
        return (
            Principal(
                subject,
                client,
                kind,
                scope if isinstance(scope, tuple) else (scope,),
                ISSUER,
            )
            if subject
            else None
        )

    async def relay(principal, payload, *, temporary=False):
        calls.append(
            (principal.subject, payload, temporary)
            if temporary
            else (principal.subject, payload)
        )
        if fail:
            raise ToolError("fixture", "sensitive fixture output")
        return {"status": "ok", "fixture": True}

    @app.post("/api/owner-jobs/relay")
    async def endpoint(request: Request):
        return await handle_pilot(
            request,
            settings=settings,
            authenticate=authenticate,
            relay=relay,
            proposals=proposals,
        )

    @app.get("/api/owner-jobs/proposals")
    @app.post("/api/owner-jobs/proposals")
    async def propose(request: Request):
        return await handle_temporary_proposal(
            request, settings=settings, authenticate=authenticate, proposals=proposals
        )

    @app.api_route(
        "/api/owner-jobs/proposals/{execution_id}", methods=["GET", "DELETE"]
    )
    async def review(execution_id: str, request: Request):
        return await handle_temporary_proposal(
            request,
            settings=settings,
            authenticate=authenticate,
            proposals=proposals,
            execution_id=execution_id,
        )

    @app.get("/api/owner-jobs/proposals/{execution_id}/status")
    async def proposal_status(execution_id: str, request: Request):
        return await handle_temporary_proposal(
            request,
            settings=settings,
            authenticate=authenticate,
            proposals=proposals,
            execution_id=execution_id,
            requester_status=True,
        )

    return TestClient(app), calls


def test_default_off(settings):
    client, calls = setup(replace(settings, owner_job_pilot_enabled=False))
    r = client.post(
        "/api/owner-jobs/relay",
        json=envelope(),
        headers={"Authorization": "Bearer good"},
    )
    assert r.status_code == 404 and not calls


@pytest.mark.parametrize(
    "overrides",
    [
        {"oauth_enabled": False},
        {"public_bootstrap_enabled": True},
        {"private_owner_subject": "alice"},
        {"owner_job_pilot_device_id": "*"},
        {"owner_job_pilot_subject": "*"},
        {"owner_job_pilot_client_id": ""},
        {"public_base_url": "http://fixture.invalid"},
    ],
)
def test_incomplete_configuration_fails(settings, overrides):
    with pytest.raises(RuntimeError):
        validate_pilot(replace(settings, **overrides))


def test_only_exact_authenticated_pilot(settings):
    validate_pilot(settings)
    client, calls = setup(settings)
    path = "/api/owner-jobs/relay"
    env = envelope()
    for token, code in (
        ("", 401),
        ("bootstrap", 401),
        ("foreign", 403),
        ("read", 403),
        ("wrong-client", 403),
    ):
        r = client.post(path, json=env, headers={"Authorization": "Bearer " + token})
        assert r.status_code == code
    assert not calls
    headers = {"Authorization": "Bearer good"}
    assert (
        client.post(
            path, json=envelope(device_id=str(uuid.uuid4())), headers=headers
        ).status_code
        == 403
    )
    assert (
        client.post(
            path,
            content=b"x" * 100000,
            headers={**headers, "Content-Type": "application/json"},
        ).status_code
        == 413
    )
    assert client.post(path, content=b"{}", headers=headers).status_code == 415
    assert (
        client.post(
            path,
            content=b'{"payload_b64":"a","payload_b64":"b"}',
            headers={**headers, "Content-Type": "application/json"},
        ).status_code
        == 400
    )
    assert not calls
    result = client.post(path, json=env, headers=headers)
    assert result.status_code == 200 and result.headers["cache-control"] == "no-store"
    assert calls == [("alice", env)]


def test_failed_relay_does_not_echo_sensitive_output(settings):
    client, calls = setup(settings, fail=True)
    result = client.post(
        "/api/owner-jobs/relay",
        json=envelope(),
        headers={"Authorization": "Bearer good"},
    )
    assert result.status_code == 409
    assert "sensitive fixture output" not in result.text
    assert len(calls) == 1


def test_temporary_mode_requires_the_disposable_pilot(settings):
    with pytest.raises(RuntimeError):
        validate_pilot(
            replace(
                settings,
                owner_job_pilot_enabled=False,
                owner_job_temporary_pilot_enabled=True,
            )
        )


def test_temporary_mode_is_explicit_and_preserves_the_signed_envelope(settings):
    temporary = replace(settings, owner_job_temporary_pilot_enabled=True)
    validate_pilot(temporary)
    client, calls = setup(temporary)
    args = {"command": "id -u", "timeout_ms": 1000}
    headers = {"Authorization": "Bearer good"}
    assert (
        client.post(
            "/api/owner-jobs/proposals", json={"arguments": args}, headers=headers
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/owner-jobs/proposals",
            json={"arguments": args},
            headers={"Authorization": "Bearer foreign-requester"},
        ).status_code
        == 403
    )
    proposal_response = client.post(
        "/api/owner-jobs/proposals",
        json={"arguments": args},
        headers={"Authorization": "Bearer requester"},
    )
    assert proposal_response.status_code == 201
    p = proposal_response.json()
    path = "/api/owner-jobs/proposals/" + p["execution_id"]
    assert (
        client.get(path, headers={"Authorization": "Bearer requester"}).status_code
        == 403
    )
    assert client.get(path, headers=headers).json() == p
    mismatched = envelope(
        execution_id=p["execution_id"],
        tool="shell.exec",
        arguments={"command": "other", "timeout_ms": 1000},
    )
    assert (
        client.post(
            "/api/owner-jobs/relay", json=mismatched, headers=headers
        ).status_code
        == 409
    )
    assert not calls
    env = envelope(execution_id=p["execution_id"], tool="shell.exec", arguments=args)
    for token in ("overbroad", "mixed"):
        assert (
            client.post(
                "/api/owner-jobs/relay",
                json=env,
                headers={"Authorization": "Bearer " + token},
            ).status_code
            == 403
        )
    assert not calls
    result = client.post("/api/owner-jobs/relay", json=env, headers=headers)
    assert result.status_code == 200
    assert calls == [("alice", env, True)]
    assert (
        client.post("/api/owner-jobs/relay", json=env, headers=headers).status_code
        == 409
    )
    assert client.get(path, headers=headers).status_code == 404


def test_temporary_proposals_are_disabled_and_can_be_denied(settings):
    args = {"command": "id -u", "timeout_ms": 1000}
    requester = {"Authorization": "Bearer requester"}
    owner = {"Authorization": "Bearer good"}
    client, calls = setup(settings)
    assert (
        client.post(
            "/api/owner-jobs/proposals", json={"arguments": args}, headers=requester
        ).status_code
        == 404
    )
    client, calls = setup(replace(settings, owner_job_temporary_pilot_enabled=True))
    p = client.post(
        "/api/owner-jobs/proposals", json={"arguments": args}, headers=requester
    ).json()
    assert client.delete(
        "/api/owner-jobs/proposals/" + p["execution_id"], headers=owner
    ).json() == {"status": "denied"}
    env = envelope(execution_id=p["execution_id"], tool="shell.exec", arguments=args)
    assert (
        client.post("/api/owner-jobs/relay", json=env, headers=owner).status_code == 409
    )
    assert not calls


def test_temporary_pilot_requires_separate_client(settings):
    with pytest.raises(RuntimeError):
        validate_pilot(
            replace(
                settings,
                owner_job_temporary_pilot_enabled=True,
                owner_job_temporary_requester_client_id=settings.owner_job_pilot_client_id,
            )
        )


def test_temporary_requester_status_is_redacted_and_isolated(settings):
    client, calls = setup(replace(settings, owner_job_temporary_pilot_enabled=True))
    requester = {"Authorization": "Bearer requester"}
    owner = {"Authorization": "Bearer good"}
    p = client.post(
        "/api/owner-jobs/proposals",
        json={"arguments": {"command": "id -u", "timeout_ms": 1000}},
        headers=requester,
    ).json()
    path = "/api/owner-jobs/proposals/" + p["execution_id"]
    response = client.get(path + "/status", headers=requester)
    assert response.status_code == 200
    assert response.json() == {
        "execution_id": p["execution_id"],
        "status": "pending",
        "proposal_expires_at": p["proposal_expires_at"],
    }
    assert response.headers["cache-control"] == "no-store"
    assert client.get(path + "/status", headers=owner).status_code == 403
    assert (
        client.get(
            path + "/status", headers={"Authorization": "Bearer foreign-requester"}
        ).status_code
        == 403
    )
    assert client.delete(path, headers=owner).status_code == 200
    assert client.get(path + "/status", headers=requester).json() == {
        "execution_id": p["execution_id"],
        "status": "denied",
    }
    assert not calls


def test_durable_http_proposal_survives_restart_and_failed_dispatch_never_retries(
    settings, tmp_path
):
    tmp_path.chmod(0o700)
    path = tmp_path / "owner-queue.sqlite3"
    key = b"p" * 32
    temporary = replace(settings, owner_job_temporary_pilot_enabled=True)
    client, calls = setup(temporary, proposals=SQLiteOwnerJobProposals(path, key))
    args = {"command": "fixture-only", "timeout_ms": 1000}
    requester = {"Authorization": "Bearer requester"}
    approver = {"Authorization": "Bearer good"}
    p = client.post(
        "/api/owner-jobs/proposals", json={"arguments": args}, headers=requester
    ).json()
    assert not calls
    review = "/api/owner-jobs/proposals/" + p["execution_id"]
    client, calls = setup(
        temporary, fail=True, proposals=SQLiteOwnerJobProposals(path, key)
    )
    assert client.get(review, headers=approver).json() == p
    env = envelope(execution_id=p["execution_id"], tool="shell.exec", arguments=args)
    result = client.post("/api/owner-jobs/relay", json=env, headers=approver)
    assert result.status_code == 409
    assert len(calls) == 1 and "sensitive fixture output" not in result.text
    client, calls = setup(temporary, proposals=SQLiteOwnerJobProposals(path, key))
    assert client.get(review + "/status", headers=requester).json() == {
        "execution_id": p["execution_id"],
        "status": "submitted",
    }
    assert (
        client.post("/api/owner-jobs/relay", json=env, headers=approver).status_code
        == 409
    )
    assert not calls


def test_durable_http_corrupted_record_fails_closed_without_reflecting_data(
    settings, tmp_path
):
    tmp_path.chmod(0o700)
    path = tmp_path / "owner-queue.sqlite3"
    temporary = replace(settings, owner_job_temporary_pilot_enabled=True)
    client, calls = setup(temporary, proposals=SQLiteOwnerJobProposals(path, b"q" * 32))
    args = {"command": "fixture-secret-argument", "timeout_ms": 1000}
    requester = {"Authorization": "Bearer requester"}
    approver = {"Authorization": "Bearer good"}
    p = client.post(
        "/api/owner-jobs/proposals", json={"arguments": args}, headers=requester
    ).json()
    with sqlite3.connect(path) as conn:
        conn.execute(
            "UPDATE proposals SET ciphertext=? WHERE execution_id=?",
            (b"tampered", p["execution_id"]),
        )
    review = "/api/owner-jobs/proposals/" + p["execution_id"]
    responses = [
        client.get(review, headers=approver),
        client.get(review + "/status", headers=requester),
        client.post(
            "/api/owner-jobs/relay",
            json=envelope(
                execution_id=p["execution_id"], tool="shell.exec", arguments=args
            ),
            headers=approver,
        ),
    ]
    for response in responses:
        assert response.status_code == 503
        assert response.json() == {"error": "proposal_store_unavailable"}
        assert response.headers["cache-control"] == "no-store"
    assert not calls


def test_approver_inbox_is_redacted_and_isolated(settings, tmp_path):
    settings = replace(settings, owner_job_temporary_pilot_enabled=True)
    store = SQLiteOwnerJobProposals(tmp_path / "queue.sqlite", b"q" * 32)
    client, calls = setup(settings, proposals=store)
    requester = {"Authorization": "Bearer requester"}
    approver = {"Authorization": "Bearer good"}
    path = "/api/owner-jobs/proposals"
    r = client.post(
        path,
        json={"arguments": {"command": "id -u", "timeout_ms": 1000}},
        headers=requester,
    )
    assert r.status_code == 201 or r.status_code == 200, r.text
    ident = r.json()["execution_id"]
    for token in (
        "requester",
        "foreign",
        "wrong-client",
        "read",
        "bootstrap",
        "overbroad",
        "mixed",
    ):
        assert client.get(
            path, headers={"Authorization": "Bearer " + token}
        ).status_code in (401, 403)
    reply = client.get(path, headers=approver)
    assert reply.status_code == 200, reply.text
    assert [row["execution_id"] for row in reply.json()["proposals"]] == [ident]
    assert "id -u" not in reply.text and "arguments" not in reply.text
    store.cancel(
        owner="alice", requester_client="requester-fixture", execution_id=ident
    )
    assert client.get(path, headers=approver).json()["proposals"] == []
    assert not calls
