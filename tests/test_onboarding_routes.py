import base64
from pathlib import Path
from types import SimpleNamespace

import pytest
from commandcore_server.db import Database
from commandcore_server.enrollment import init_message
from commandcore_server.models import Principal
from commandcore_server.onboarding_routes import install_routes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient


@pytest.fixture
def panel(tmp_path):
    db = Database(str(tmp_path / "db.sqlite3"))
    app = FastAPI()

    async def principal(request: Request):
        subject = request.headers.get("test-subject")
        if not subject:
            raise HTTPException(401, "authentication required")
        return Principal(
            subject,
            "test-panel",
            "oauth2-panel",
            (
                ()
                if request.headers.get("test-no-scope") == "yes"
                else (
                    ("commandcore:read", "commandcore:standard", "commandcore:full")
                    if request.headers.get("test-full-scope") == "yes"
                    else ("commandcore:read", "commandcore:standard")
                )
            ),
        )

    class Agents:
        disconnected = []
        online_ids = []

        async def online_device_ids(self):
            return self.online_ids

        async def disconnect_device(self, device_id, *, revoked: bool = False):
            self.disconnected.append(device_id)
            self.revoked_disconnects = getattr(self, "revoked_disconnects", [])
            if revoked:
                self.revoked_disconnects.append(device_id)

    agents = Agents()
    settings = SimpleNamespace(
        bootstrap_subject="registry",
        enrollment_ttl_seconds=600,
        public_base_url="https://panel.example",
        panel_oauth_client_id="",
    )
    service = install_routes(
        app,
        db,
        settings,
        principal,
        lambda r: r.headers.get("origin") in {None, "https://panel.example"},
        None,
        Path(__file__),
        agents,
    )
    client = TestClient(app, base_url="https://panel.example")
    return client, db, service, agents


def begin(client, ceiling="STANDARD"):
    key = Ed25519PrivateKey.generate()
    metadata = dict(
        display_name="disposable",
        hostname="disposable",
        platform="Linux",
        architecture="x86_64",
        agent_version="candidate",
        protocol_version="1",
        capabilities={"filesystem": True},
        local_ceiling=ceiling,
        public_key_b64=base64.b64encode(
            key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        ).decode(),
    )
    response = client.post(
        "/api/enrollment/start",
        json={
            **metadata,
            "proof": base64.b64encode(key.sign(init_message(metadata))).decode(),
        },
    )
    assert response.status_code == 200
    item = response.json()
    assert response.headers["cache-control"] == "no-store"
    item["view_token"] = item["verification_uri"].split("#")[1]
    item["proof"] = base64.b64encode(
        key.sign(
            f"commandcore-enroll-claim-v1\n{item['id']}\n{item['poll_token']}".encode()
        )
    ).decode()
    return item


def operator(subject="operator"):
    return {"test-subject": subject, "origin": "https://panel.example"}


def approve(client, item):
    body = {"view_token": item["view_token"]}
    assert (
        client.post("/api/enrollment/review", headers=operator(), json=body).status_code
        == 200
    )
    body.update(code=item["verification_code"], approve=True, grant_to_me=True)
    assert (
        client.post(
            "/api/enrollment/decision", headers=operator(), json=body
        ).status_code
        == 200
    )
    response = client.post(
        "/api/enrollment/poll",
        json={"poll_token": item["poll_token"], "proof": item["proof"]},
    )
    assert response.status_code == 200
    return response.json()["device_id"]


def test_device_audit_is_manager_scoped_and_contains_no_arguments_or_credentials(panel):
    client, _, _, _ = panel
    device_id = approve(client, begin(client))
    path = "/api/managed-devices/" + device_id + "/audit"
    assert client.get(path).status_code == 401
    assert client.get(path, headers=operator("stranger")).status_code == 404
    response = client.get(path, headers=operator())
    assert (
        response.status_code == 200 and response.headers["cache-control"] == "no-store"
    )
    events = response.json()["events"]
    assert events and any(event["tool"] == "enrollment.consumed" for event in events)
    assert all(
        set(event) == {"timestamp", "tool", "status", "duration_ms", "risk_class"}
        for event in events
    )


def test_http_authentication_csrf_reviewer_isolation_and_input_limits(
    panel, monkeypatch
):
    from commandcore_server import enrollment

    # Requests must remain in one limiter window even on a loaded runner.
    now = enrollment.time.time()
    monkeypatch.setattr(enrollment, "time", SimpleNamespace(time=lambda: now))
    client, _, _, _ = panel
    item = begin(client)
    body = {"view_token": item["view_token"]}
    assert client.post("/api/enrollment/review", json=body).status_code == 401
    assert (
        client.post(
            "/api/enrollment/review", headers={"test-subject": "operator"}, json=body
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/enrollment/review",
            headers={**operator(), "origin": "https://evil.example"},
            json=body,
        ).status_code
        == 403
    )
    assert (
        client.post("/api/enrollment/review", headers=operator(), json=body).status_code
        == 200
    )
    assert (
        client.get("/api/enrollment/pending", headers=operator("stranger")).json()[
            "enrollments"
        ]
        == []
    )
    assert (
        len(
            client.get("/api/enrollment/pending", headers=operator()).json()[
                "enrollments"
            ]
        )
        == 1
    )
    for _ in range(21):
        response = client.post(
            "/api/enrollment/decision",
            headers=operator(),
            json={**body, "code": "AAAA-AAAA", "approve": True},
        )
    assert response.status_code == 429
    assert response.headers["retry-after"] == "60"
    assert (
        client.post(
            "/api/enrollment/poll", json={"poll_token": "short", "proof": "x"}
        ).status_code
        == 422
    )


def test_managers_cannot_access_others_or_raise_ceiling(panel):
    client, db, _, agents = panel
    device_id = approve(client, begin(client, "READ_ONLY"))
    path = "/api/managed-devices/" + device_id
    assert (
        client.get("/api/managed-devices", headers=operator("stranger")).json()[
            "devices"
        ]
        == []
    )
    assert (
        client.patch(
            path, headers=operator("stranger"), json={"display_name": "stolen"}
        ).status_code
        == 404
    )
    assert (
        client.put(
            path + "/grants",
            headers=operator(),
            json={"subject": "second", "profile": "STANDARD"},
        ).status_code
        == 403
    )
    assert (
        client.put(
            path + "/grants",
            headers=operator(),
            json={"subject": "second", "profile": "FULL_CONTROL"},
        ).status_code
        == 403
    )
    assert (
        client.put(
            path + "/grants",
            headers=operator(),
            json={"subject": "second", "profile": "READ_ONLY"},
        ).status_code
        == 200
    )
    assert (
        client.patch(
            path, headers=operator(), json={"display_name": "renamed"}
        ).status_code
        == 200
    )
    assert db.get_device(device_id)["display_name"] == "renamed"
    assert (
        client.delete(path + "/grants?subject=second", headers=operator()).status_code
        == 200
    )
    assert db.list_accessible_devices("second") == []
    assert client.post(path + "/revoke", headers=operator()).status_code == 200
    assert agents.disconnected == [device_id]
    assert db.get_device(device_id)["status"] == "revoked"
    assert (
        client.put(
            path + "/grants",
            headers=operator(),
            json={"subject": "second", "profile": "READ_ONLY"},
        ).status_code
        == 409
    )


def test_managed_permission_upgrade_requires_online_local_helper_not_auth_scope(panel):
    client, db, _, agents = panel
    device_id = approve(client, begin(client))
    path = "/api/managed-devices/" + device_id + "/permissions"
    headers = operator()
    full = {**headers, "test-full-scope": "yes"}
    body = {"profile": "FULL_CONTROL", "expected_profile": "STANDARD"}
    assert client.put(path, headers=operator("stranger"), json=body).status_code == 404
    assert (
        client.put(path, headers={"test-subject": "operator"}, json=body).status_code
        == 403
    )
    assert client.put(path, headers=headers, json=body).status_code == 409
    assert client.put(path, headers=full, json=body).status_code == 409
    agents.online_ids = [device_id]
    assert client.put(path, headers=full, json=body).status_code == 409
    # A healthy helper alone cannot override the Agent's STANDARD ceiling.
    db.mark_online(
        device_id,
        ip="127.0.0.1",
        agent_version="candidate",
        capabilities={
            "privileged_helper": True,
            "local_max_permission_profile": "STANDARD",
        },
        agent_protocol_version="1",
    )
    assert client.put(path, headers=full, json=body).status_code == 409
    assert db.get_device(device_id)["permission_profile"] == "STANDARD"
    db.mark_online(
        device_id,
        ip="127.0.0.1",
        agent_version="candidate",
        capabilities={
            "privileged_helper": True,
            "local_max_permission_profile": "FULL_CONTROL",
        },
        agent_protocol_version="1",
    )
    response = client.put(path, headers=full, json=body)
    assert response.status_code == 200, response.text
    assert db.get_device(device_id)["permission_profile"] == "FULL_CONTROL"
    assert client.put(path, headers=full, json=body).status_code == 409
    assert (
        client.put(
            path,
            headers=headers,
            json={"profile": "STANDARD", "expected_profile": "FULL_CONTROL"},
        ).status_code
        == 200
    )
    assert db.get_device(device_id)["permission_profile"] == "STANDARD"
    # A panel downgrade must not require reinstalling the healthy local helper.
    restored = client.put(
        path,
        headers=full,
        json={"profile": "FULL_CONTROL", "expected_profile": "STANDARD"},
    )
    assert restored.status_code == 200, restored.text
    assert db.get_device(device_id)["permission_profile"] == "FULL_CONTROL"
    assert (
        client.put(
            path,
            headers=headers,
            json={"profile": "STANDARD", "expected_profile": "FULL_CONTROL"},
        ).status_code
        == 200
    )
    events = client.get(path.replace("/permissions", "/audit"), headers=full).json()[
        "events"
    ]
    assert any(event["tool"] == "enrollment.device.permission" for event in events)


def test_full_grant_needs_active_helper_not_auth_scope(panel):
    client, db, _, agents = panel
    did = approve(client, begin(client))
    path = "/api/managed-devices/" + did
    full = {**operator(), "test-full-scope": "yes"}
    body = {"subject": "other", "profile": "FULL_CONTROL"}
    assert client.put(path + "/grants", headers=full, json=body).status_code == 403
    db.mark_online(
        did,
        ip="127.0.0.1",
        agent_version="candidate",
        capabilities={
            "privileged_helper": True,
            "local_max_permission_profile": "FULL_CONTROL",
        },
        agent_protocol_version="1",
    )
    assert client.put(path + "/grants", headers=full, json=body).status_code == 409
    agents.online_ids = [did]
    assert (
        client.put(
            path + "/permissions",
            headers=full,
            json={"profile": "FULL_CONTROL", "expected_profile": "STANDARD"},
        ).status_code
        == 200
    )
    assert (
        client.put(path + "/grants", headers=operator(), json=body).status_code == 200
    )
    assert client.put(path + "/grants", headers=full, json=body).status_code == 200


def test_managed_rename_preserves_identity_permission_and_grants(panel):
    client, db, _, _ = panel
    did = approve(client, begin(client, "STANDARD"))
    path = "/api/managed-devices/" + did
    before = db.get_device(did)
    assert (
        client.put(
            path + "/grants",
            headers=operator(),
            json={"subject": "second", "profile": "STANDARD"},
        ).status_code
        == 200
    )
    grant_before = db.list_accessible_devices("second")
    resp = client.patch(path, headers=operator(), json={"display_name": "netti"})
    assert resp.status_code == 200, resp.text
    after = db.get_device(did)
    assert after["id"] == before["id"] == did
    assert after["display_name"] == "netti"
    assert after["permission_profile"] == before["permission_profile"]
    assert after["owner_id"] == before["owner_id"]
    grant_after = db.list_accessible_devices("second")
    assert [
        (g["id"], g["permission_profile"], g.get("access_max_permission_profile"))
        for g in grant_after
    ] == [
        (g["id"], g["permission_profile"], g.get("access_max_permission_profile"))
        for g in grant_before
    ]
    listed = client.get("/api/managed-devices", headers=operator()).json()["devices"]
    assert any(d["id"] == did and d["display_name"] == "netti" for d in listed)
    audit = client.get(path + "/audit", headers=operator()).json()["events"]
    assert any(e["tool"] == "enrollment.device.rename" for e in audit)
    assert (
        client.patch(
            path, headers=operator("stranger"), json={"display_name": "hijack"}
        ).status_code
        == 404
    )
    assert db.get_device(did)["display_name"] == "netti"
    assert client.post(path + "/revoke", headers=operator()).status_code == 200
    assert (
        client.patch(
            path, headers=operator(), json={"display_name": "resurrect"}
        ).status_code
        == 409
    )


def test_one_step_self_permission_is_atomic_and_reversible(panel):
    client, db, _, agents = panel
    did = approve(client, begin(client))
    path = "/api/managed-devices/" + did + "/my-permission"
    full = {**operator(), "test-full-scope": "yes"}
    grants = lambda: {
        g["subject"]: g["max_permission_profile"]
        for g in db.list_device_grants("registry", did)
    }
    previous = grants().get("operator")
    assert previous is not None
    body = {
        "profile": "FULL_CONTROL",
        "expected_profile": "STANDARD",
        "expected_grant": previous,
    }
    assert client.put(path, json=body).status_code == 401
    assert client.put(path, headers=operator("stranger"), json=body).status_code == 404
    assert client.put(path, headers=operator(), json=body).status_code == 409
    assert client.put(path, headers=full, json=body).status_code == 409
    assert db.get_device(did)["permission_profile"] == "STANDARD"
    assert grants()["operator"] == previous

    agents.online_ids = [did]
    db.mark_online(
        did,
        ip="127.0.0.1",
        agent_version="candidate",
        capabilities={
            "privileged_helper": True,
            "local_max_permission_profile": "STANDARD",
        },
        agent_protocol_version="1",
    )
    assert client.put(path, headers=full, json=body).status_code == 409
    db.mark_online(
        did,
        ip="127.0.0.1",
        agent_version="candidate",
        capabilities={
            "privileged_helper": True,
            "local_max_permission_profile": "FULL_CONTROL",
        },
        agent_protocol_version="1",
    )
    assert (
        client.put(
            path,
            headers={**full, "origin": "https://evil.example"},
            json=body,
        ).status_code
        == 403
    )
    assert (
        client.put(
            path,
            headers=full,
            json={
                **body,
                "expected_grant": (
                    "READ_ONLY" if previous != "READ_ONLY" else "STANDARD"
                ),
            },
        ).status_code
        == 409
    )

    elevated = client.put(path, headers=full, json=body)
    assert elevated.status_code == 200, elevated.text
    assert elevated.headers["cache-control"] == "no-store"
    assert db.get_device(did)["permission_profile"] == "FULL_CONTROL"
    assert grants()["operator"] == "FULL_CONTROL"
    assert client.put(path, headers=full, json=body).status_code == 409

    lowered = client.put(
        path,
        headers=operator(),
        json={
            "profile": "STANDARD",
            "expected_profile": "FULL_CONTROL",
            "expected_grant": "FULL_CONTROL",
        },
    )
    assert lowered.status_code == 200, lowered.text
    assert db.get_device(did)["permission_profile"] == "STANDARD"
    assert grants()["operator"] == "STANDARD"

    # Exercise all three panel levels, not just the Full/Standard switch.
    read_only = client.put(
        path,
        headers=operator(),
        json={
            "profile": "READ_ONLY",
            "expected_profile": "STANDARD",
            "expected_grant": "STANDARD",
        },
    )
    assert read_only.status_code == 200, read_only.text
    assert db.get_device(did)["permission_profile"] == "READ_ONLY"
    assert grants()["operator"] == "READ_ONLY"

    restored_standard = client.put(
        path,
        headers=operator(),
        json={
            "profile": "STANDARD",
            "expected_profile": "READ_ONLY",
            "expected_grant": "READ_ONLY",
        },
    )
    assert restored_standard.status_code == 200, restored_standard.text
    assert db.get_device(did)["permission_profile"] == "STANDARD"
    assert grants()["operator"] == "STANDARD"
    assert (
        client.put(
            path,
            headers=full,
            json={
                "profile": "FULL_CONTROL",
                "expected_profile": "STANDARD",
                "expected_grant": "FULL_CONTROL",
            },
        ).status_code
        == 409
    )
    assert (
        client.put(
            path,
            headers=full,
            json={
                "profile": "FULL_CONTROL",
                "expected_profile": "STANDARD",
                "expected_grant": "STANDARD",
            },
        ).status_code
        == 200
    )
    assert db.get_device(did)["permission_profile"] == "FULL_CONTROL"
    assert grants()["operator"] == "FULL_CONTROL"
    assert any(
        e["tool"] == "enrollment.device.self_permission"
        for e in client.get(
            "/api/managed-devices/" + did + "/audit", headers=full
        ).json()["events"]
    )


def test_one_step_self_permission_refuses_offline_local_ceiling_and_registry(panel):
    client, db, _, agents = panel
    did = approve(client, begin(client))
    path = "/api/managed-devices/" + did + "/my-permission"
    prior = next(
        g["max_permission_profile"]
        for g in db.list_device_grants("registry", did)
        if g["subject"] == "operator"
    )
    request = {
        "profile": "FULL_CONTROL",
        "expected_profile": "STANDARD",
        "expected_grant": prior,
    }
    full = {**operator(), "test-full-scope": "yes"}
    assert client.put(path, headers=full, json=request).status_code == 409
    agents.online_ids = [did]
    assert client.put(path, headers=full, json=request).status_code == 409
    assert db.get_device(did)["permission_profile"] == "STANDARD"
    assert (
        client.put(
            path,
            headers=full,
            json={
                "profile": "STANDARD",
                "expected_profile": "READ_ONLY",
                "expected_grant": prior,
            },
        ).status_code
        == 409
    )


def test_default_full_initial_preference_requires_local_helper_not_auth_scope(panel):
    client, db, _, agents = panel
    item = begin(client)
    request = {"view_token": item["view_token"]}
    assert (
        client.post(
            "/api/enrollment/review", headers=operator(), json=request
        ).status_code
        == 200
    )
    consent = {
        **request,
        "code": item["verification_code"],
        "approve": True,
        "grant_to_me": True,
        "initial_permission": "FULL_CONTROL",
    }
    path = "/api/enrollment/decision"
    # Device enrollment is authorized by the panel manager and local Agent,
    # not by the identity provider's OAuth access-token scopes.
    assert client.post(path, headers=operator(), json=consent).status_code == 200
    claimed = client.post(
        "/api/enrollment/poll",
        json={"poll_token": item["poll_token"], "proof": item["proof"]},
    ).json()
    device = claimed["device_id"]
    assert db.get_device(device)["permission_profile"] == "STANDARD"
    agents.online_ids.append(device)
    helper = {"local_max_permission_profile": "FULL_CONTROL", "privileged_helper": True}
    db.mark_online(
        device,
        ip="127.0.0.1",
        agent_version="test",
        capabilities=helper,
        agent_protocol_version="1",
    )
    db.update_runtime_capabilities(device, helper)
    assert db.get_device(device)["permission_profile"] == "FULL_CONTROL"
    assert (
        db.list_device_grants("registry", device)[0]["max_permission_profile"]
        == "FULL_CONTROL"
    )
    response = client.put(
        "/api/managed-devices/" + device + "/my-permission",
        headers={**operator(), "test-full-scope": "yes"},
        json={
            "profile": "STANDARD",
            "expected_profile": "FULL_CONTROL",
            "expected_grant": "FULL_CONTROL",
        },
    )
    assert response.status_code == 200, response.text
    db.update_runtime_capabilities(device, helper)
    assert db.get_device(device)["permission_profile"] == "STANDARD"


def test_enrollment_does_not_allow_unauthorized_full_opt_in(panel):
    client, _, _, _ = panel
    item = begin(client)
    assert (
        client.post(
            "/api/enrollment/review",
            headers=operator(),
            json={"view_token": item["view_token"]},
        ).status_code
        == 200
    )
    payload = {
        "view_token": item["view_token"],
        "code": item["verification_code"],
        "approve": True,
        "grant_to_me": False,
        "initial_permission": "FULL_CONTROL",
    }
    response = client.post(
        "/api/enrollment/decision",
        headers={**operator(), "test-full-scope": "yes"},
        json=payload,
    )
    assert response.status_code == 400


def test_first_party_panel_can_manage_without_oauth_scopes(panel):
    client, db, _, agents = panel
    device_id = approve(client, begin(client))
    panel_headers = {**operator(), "test-no-scope": "yes"}
    assert client.get("/api/managed-devices", headers=panel_headers).status_code == 200
    assert (
        client.patch(
            "/api/managed-devices/" + device_id,
            headers=panel_headers,
            json={"display_name": "renamed by panel"},
        ).status_code
        == 200
    )
    assert db.get_device(device_id)["display_name"] == "renamed by panel"
    path = "/api/managed-devices/" + device_id + "/my-permission"
    grants = db.list_device_grants("registry", device_id)
    current = next(
        g["max_permission_profile"] for g in grants if g["subject"] == "operator"
    )
    body = {
        "profile": "FULL_CONTROL",
        "expected_profile": "STANDARD",
        "expected_grant": current,
    }
    assert client.put(path, headers=panel_headers, json=body).status_code == 409
    agents.online_ids = [device_id]
    db.mark_online(
        device_id,
        ip="127.0.0.1",
        agent_version="candidate",
        capabilities={
            "privileged_helper": True,
            "local_max_permission_profile": "FULL_CONTROL",
        },
        agent_protocol_version="1",
    )
    assert client.put(path, headers=panel_headers, json=body).status_code == 200
    assert db.get_device(device_id)["permission_profile"] == "FULL_CONTROL"
    assert (
        db.list_device_grants("registry", device_id)[0]["max_permission_profile"]
        == "FULL_CONTROL"
    )
    assert (
        client.put(
            path,
            headers={**panel_headers, "origin": "https://evil.example"},
            json={
                **body,
                "expected_profile": "FULL_CONTROL",
                "expected_grant": "FULL_CONTROL",
                "profile": "STANDARD",
            },
        ).status_code
        == 403
    )
    assert (
        client.put(path, headers={**panel_headers, "origin": ""}, json=body).status_code
        == 403
    )
    assert (
        client.put(
            path,
            headers=panel_headers,
            json={
                "profile": "STANDARD",
                "expected_profile": "FULL_CONTROL",
                "expected_grant": "FULL_CONTROL",
            },
        ).status_code
        == 200
    )
    assert db.get_device(device_id)["permission_profile"] == "STANDARD"


@pytest.mark.parametrize("dashboard", [False, True])
@pytest.mark.parametrize("ceiling", ["READ_ONLY", "STANDARD"])
def test_initial_read_only_is_policy_not_local_ceiling(panel, dashboard, ceiling):
    client, db, _, agents = panel
    item = begin(client, ceiling=ceiling)
    assert (
        client.post(
            "/api/enrollment/review",
            headers=operator(),
            json={"view_token": item["view_token"]},
        ).status_code
        == 200
    )
    decision = dict(
        code=item["verification_code"],
        approve=True,
        grant_to_me=True,
        initial_permission="READ_ONLY",
    )
    path = "/api/enrollment/decision"
    if dashboard:
        path = f"/api/enrollment/pending/{item['id']}/decision"
    else:
        decision["view_token"] = item["view_token"]
    assert (
        client.post(path, headers=operator("stranger"), json=decision).status_code
        == 400
    )
    assert client.post(path, headers=operator(), json=decision).status_code == 200
    claim = client.post(
        "/api/enrollment/poll",
        json={
            "poll_token": item["poll_token"],
            "proof": item["proof"],
        },
    ).json()
    did = claim["device_id"]
    assert claim["permission_ceiling"] == ceiling
    assert db.get_device(did)["permission_profile"] == "READ_ONLY"
    assert db.get_device(did)["capabilities"]["local_max_permission_profile"] == ceiling
    assert (
        db.get_accessible_device("operator", did)["access_max_permission_profile"]
        == "READ_ONLY"
    )
    assert db.get_accessible_device("stranger", did) is None
    healthy = {
        "local_max_permission_profile": "FULL_CONTROL",
        "privileged_helper": True,
    }
    db.mark_online(
        did,
        ip="127.0.0.1",
        agent_version="test",
        capabilities=healthy,
        agent_protocol_version="1",
    )
    db.update_runtime_capabilities(did, healthy)
    agents.online_ids = [did]
    assert db.get_device(did)["permission_profile"] == "READ_ONLY"
    assert (
        db.get_accessible_device("operator", did)["access_max_permission_profile"]
        == "READ_ONLY"
    )
    path = f"/api/managed-devices/{did}/my-permission"
    previous = "READ_ONLY"
    for profile in ("STANDARD", "FULL_CONTROL", "READ_ONLY", "FULL_CONTROL"):
        response = client.put(
            path,
            headers=operator(),
            json={
                "profile": profile,
                "expected_profile": previous,
                "expected_grant": previous,
            },
        )
        assert response.status_code == 200, response.text
        assert db.get_device(did)["permission_profile"] == profile
        assert (
            db.get_accessible_device("operator", did)["access_max_permission_profile"]
            == profile
        )
        previous = profile
