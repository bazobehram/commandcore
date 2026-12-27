import concurrent.futures
import uuid

import pytest
from commandcore_server.owner_job_proposals import OwnerJobProposals

DEVICE = str(uuid.uuid4())
AUDIENCE = "https://fixture.invalid"


def create(store, **overrides):
    values = {
        "owner": "alice",
        "requester_client": "agent",
        "approver_client": "phone",
        "device_id": DEVICE,
        "audience": AUDIENCE,
        "arguments": {"command": "id -u", "timeout_ms": 1000},
        "now": 1000,
    }
    return store.create(**(values | overrides))


def job(proposal, **overrides):
    return {
        "execution_id": proposal["execution_id"],
        "device_id": proposal["device_id"],
        "audience": proposal["audience"],
        "tool": proposal["tool"],
        "arguments": proposal["arguments"],
        "profile": "FULL_CONTROL",
        "issued_at": 1000,
        "expires_at": 1060,
        **overrides,
    }


def test_exact_operation_owner_and_independent_client_bound_and_one_use():
    store = OwnerJobProposals()
    p = create(store)
    with pytest.raises(ValueError):
        store.preview(
            owner="bob",
            approver_client="phone",
            execution_id=p["execution_id"],
            now=1000,
        )
    with pytest.raises(ValueError):
        store.preview(
            owner="alice",
            approver_client="agent",
            execution_id=p["execution_id"],
            now=1000,
        )
    copy = store.preview(
        owner="alice", approver_client="phone", execution_id=p["execution_id"], now=1000
    )
    copy["arguments"]["command"] = "altered"
    for changed in (
        job(p, arguments=copy["arguments"]),
        job(p, device_id=str(uuid.uuid4())),
        job(p, audience="https://other.invalid"),
        job(p, profile="STANDARD"),
        job(p, tool="process.start"),
        job(p, expires_at=1000),
    ):
        with pytest.raises(ValueError):
            store.consume(owner="alice", approver_client="phone", job=changed, now=1000)
    store.consume(owner="alice", approver_client="phone", job=job(p), now=1000)
    with pytest.raises(ValueError):
        store.consume(owner="alice", approver_client="phone", job=job(p), now=1000)


def test_denial_expiry_and_distinct_clients():
    store = OwnerJobProposals()
    with pytest.raises(ValueError):
        create(store, approver_client="agent")
    p = create(store)
    store.deny(
        owner="alice", approver_client="phone", execution_id=p["execution_id"], now=1000
    )
    with pytest.raises(ValueError):
        store.consume(owner="alice", approver_client="phone", job=job(p), now=1000)
    p = create(store)
    with pytest.raises(ValueError):
        store.preview(
            owner="alice",
            approver_client="phone",
            execution_id=p["execution_id"],
            now=1300,
        )


@pytest.mark.parametrize(
    "arguments",
    [
        {"command": "", "timeout_ms": 1000},
        {"command": "id", "timeout_ms": True},
        {"command": "id", "timeout_ms": 10001},
        {"command": "id", "timeout_ms": 1000, "env": {"SECRET": "fixture"}},
        {"command": "id", "timeout_ms": 1000, "cwd": "relative"},
    ],
)
def test_reject_unsupported_or_unbounded_operations(arguments):
    with pytest.raises(ValueError):
        create(OwnerJobProposals(), arguments=arguments)


def test_concurrent_consumption_only_one_claim():
    store = OwnerJobProposals()
    p = create(store)

    def claim(_):
        try:
            store.consume(owner="alice", approver_client="phone", job=job(p), now=1000)
            return True
        except ValueError:
            return False

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(claim, range(8))) == 1


def test_requester_status_is_redacted_and_bound_to_requester():
    store = OwnerJobProposals()
    p = create(store)
    key = p["execution_id"]

    def status(now=1000, owner="alice", client="agent"):
        return store.requester_status(
            owner=owner, requester_client=client, execution_id=key, now=now
        )

    assert status() == {
        "execution_id": key,
        "status": "pending",
        "proposal_expires_at": 1300,
    }
    with pytest.raises(ValueError):
        status(owner="bob")
    with pytest.raises(ValueError):
        status(client="phone")
    store.deny(owner="alice", approver_client="phone", execution_id=key, now=1001)
    assert status(1002) == {"execution_id": key, "status": "denied"}
    with pytest.raises(ValueError):
        status(1301)


def test_submitted_is_not_success_and_expired_is_visible():
    store = OwnerJobProposals()
    p = create(store)
    store.consume(owner="alice", approver_client="phone", job=job(p), now=1000)
    assert (
        store.requester_status(
            owner="alice",
            requester_client="agent",
            execution_id=p["execution_id"],
            now=1001,
        )["status"]
        == "submitted"
    )
    p = create(store)
    assert (
        store.requester_status(
            owner="alice",
            requester_client="agent",
            execution_id=p["execution_id"],
            now=1300,
        )["status"]
        == "expired"
    )
