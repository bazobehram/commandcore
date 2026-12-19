import json
from commandcore_agent.runtime_health import write_health


def test_runtime_health_marker_is_atomic_and_secret_free(tmp_path):
    path = tmp_path / "health.json"
    write_health(
        path,
        version="0.6.0",
        device_id="dev-1",
        protocol_version="1",
        key_generation=2,
        connected=True,
    )
    data = json.loads(path.read_text())
    assert data["version"] == "0.6.0"
    assert data["connected"] is True
    assert data["device_id"] == "dev-1"
    assert "token" not in data and "private" not in data


def test_server_build_sha_sanitizes_and_truncates(monkeypatch):
    from commandcore_server import build_sha

    monkeypatch.delenv("COMMANDCORE_BUILD_SHA", raising=False)
    assert build_sha() == ""

    monkeypatch.setenv(
        "COMMANDCORE_BUILD_SHA", "FD8BD22FB9FD89C844054760BCBB25CE594F1B1C"
    )
    assert build_sha() == "fd8bd22"

    for invalid in ("not-a-sha", "123456", "abc1234;rm", ""):
        monkeypatch.setenv("COMMANDCORE_BUILD_SHA", invalid)
        assert build_sha() == ""
