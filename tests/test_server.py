"""Tests for the sentinel HTTP server."""

import json
import os

import pytest
import yaml
from aiohttp import web
from aiohttp.test_utils import AioHTTPTestCase, unittest_run_loop

from sentinel.config import load_config
from sentinel.crypto import generate_keypair
from sentinel.server import create_app, remove_pid
from tests.conftest import SAMPLE_CONFIG


@pytest.fixture
def sentinel_app(tmp_path):
    """Create a sentinel app with test config."""
    # Write config
    config_path = tmp_path / "sentinel.yaml"
    cfg = {**SAMPLE_CONFIG}
    cfg["server"] = {**cfg["server"], "data_dir": str(tmp_path / "data")}
    config_path.write_text(yaml.dump(cfg))

    # Generate keys
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    generate_keypair(data_dir / "keys")

    config = load_config(config_path)
    return create_app(config)


async def test_health(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)
    resp = await client.get("/health")
    assert resp.status == 200
    data = await resp.json()
    assert data["status"] == "ok"
    assert data["chain_length"] == 0
    assert data["session"] is None


async def test_session_starts_separate_receipt_log(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)

    resp = await client.post("/session", json={"session_file": "/tmp/one.jsonl"})
    assert resp.status == 200
    first = await resp.json()
    assert first["chain_length"] == 0

    await client.post("/gate", json={
        "tool_name": "read",
        "tool_input": {"file_path": "/test.py"},
    })
    assert (await (await client.get("/health")).json())["chain_length"] == 1

    resp = await client.post("/session", json={"session_file": "/tmp/two.jsonl"})
    assert resp.status == 200
    second = await resp.json()
    assert second["chain_length"] == 0
    assert second["session"]["id"] != first["session"]["id"]
    assert (await (await client.get("/health")).json())["chain_length"] == 0


async def test_session_resume_existing_receipt_log(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)

    await client.post("/session", json={"session_file": "/tmp/one.jsonl"})
    await client.post("/gate", json={
        "tool_name": "read",
        "tool_input": {"file_path": "/test.py"},
    })

    resp = await client.post("/session", json={"session_file": "/tmp/one.jsonl"})
    assert resp.status == 200
    data = await resp.json()
    assert data["chain_length"] == 1


async def test_session_end_clears_active_session(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)

    await client.post("/session", json={"session_file": "/tmp/one.jsonl"})
    resp = await client.post("/session/end", json={"session_file": "/tmp/one.jsonl", "reason": "quit"})
    assert resp.status == 200
    data = await resp.json()
    assert data["ended"] is True
    assert data["session"]["ended_at"] >= data["session"]["started_at"]

    health = await (await client.get("/health")).json()
    assert health["session"] is None
    assert health["chain_length"] == 0


async def test_session_end_mismatch(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)

    await client.post("/session", json={"session_file": "/tmp/one.jsonl"})
    resp = await client.post("/session/end", json={"session_file": "/tmp/two.jsonl"})
    assert resp.status == 409


async def test_session_missing_key(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)
    resp = await client.post("/session", json={})
    assert resp.status == 400


@pytest.mark.parametrize("path", ["/session", "/session/end", "/gate", "/receipt", "/transition"])
async def test_post_routes_refuse_a_body_nested_past_the_recursion_limit(
    aiohttp_client, sentinel_app, path
):
    """json.loads raises RecursionError on this body, not JSONDecodeError; the
    Rust server answers 400 (tests/server.rs), so must this one."""
    client = await aiohttp_client(sentinel_app)
    body = b"[" * 100_000 + b"]" * 100_000
    resp = await client.post(path, data=body, headers={"Content-Type": "application/json"})
    assert resp.status == 400
    assert (await resp.json()) == {"error": "Invalid JSON"}
    # the server still answers afterwards
    assert (await client.get("/health")).status == 200


async def test_state(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)
    resp = await client.get("/state")
    assert resp.status == 200
    data = await resp.json()
    assert data["current"] == "idle"
    assert "allowed_tools" in data
    assert "available_transitions" in data


async def test_gate_allows_tool_in_state(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)
    resp = await client.post("/gate", json={
        "tool_name": "read",
        "tool_input": {"file_path": "/test.py"},
    })
    assert resp.status == 200
    data = await resp.json()
    assert data["decision"] == "allow"
    assert "[Sentinel]" in data["context"]


async def test_gate_denies_tool_not_in_state(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)
    # First transition to a restricted state
    await client.post("/transition", json={"to_state": "planning"})
    # Write is not allowed in planning
    resp = await client.post("/gate", json={
        "tool_name": "write",
        "tool_input": {"file_path": "/test.py"},
    })
    assert resp.status == 200
    data = await resp.json()
    assert data["decision"] == "deny"


async def test_gate_creates_receipt(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)
    await client.post("/gate", json={
        "tool_name": "read",
        "tool_input": {"file_path": "/test.py"},
    })
    resp = await client.get("/health")
    data = await resp.json()
    assert data["chain_length"] == 1


async def test_gate_auto_transition(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)
    # Move to developing first
    await client.post("/transition", json={"to_state": "developing"})
    # Bash with test command should auto-transition to testing
    await client.post("/gate", json={
        "tool_name": "bash",
        "tool_input": {"command": "pnpm test"},
    })
    resp = await client.get("/state")
    data = await resp.json()
    assert data["current"] == "testing"


async def test_receipt_endpoint(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)
    resp = await client.post("/receipt", json={
        "tool_name": "read",
        "tool_input": {"file_path": "/test.py"},
        "tool_response": {"content": "hello world"},
    })
    assert resp.status == 200
    data = await resp.json()
    assert "receipt=" in data["context"]


async def test_transition_endpoint(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)
    resp = await client.post("/transition", json={
        "to_state": "developing",
        "reason": "starting work",
    })
    assert resp.status == 200
    data = await resp.json()
    assert data["previous"] == "idle"
    assert data["current"] == "developing"


async def test_transition_to_invalid_state(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)
    resp = await client.post("/transition", json={"to_state": "nonexistent"})
    assert resp.status == 400


async def test_transition_missing_to_state(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)
    resp = await client.post("/transition", json={})
    assert resp.status == 400


async def test_gate_invalid_json(aiohttp_client, sentinel_app):
    client = await aiohttp_client(sentinel_app)
    resp = await client.post("/gate", data=b"not json", headers={"Content-Type": "application/json"})
    assert resp.status == 400


async def test_full_flow(aiohttp_client, sentinel_app):
    """Test a complete gate -> execute -> receipt flow."""
    client = await aiohttp_client(sentinel_app)

    # Gate check
    gate_resp = await client.post("/gate", json={
        "tool_name": "read",
        "tool_input": {"file_path": "/src/main.py"},
    })
    assert (await gate_resp.json())["decision"] == "allow"

    # Post-execution receipt
    receipt_resp = await client.post("/receipt", json={
        "tool_name": "read",
        "tool_input": {"file_path": "/src/main.py"},
        "tool_response": {"content": "import os\n"},
    })
    assert receipt_resp.status == 200

    # Verify chain grew
    health = await (await client.get("/health")).json()
    assert health["chain_length"] == 2  # gate + receipt


def test_remove_pid_leaves_a_pid_file_that_is_not_text(tmp_path):
    """Shutdown must not crash on a PID file that is not UTF-8 (the Rust
    server leaves it too); a file holding our own PID is removed."""
    pid_file = tmp_path / "sentinel.pid"
    pid_file.write_bytes(b"\xff\xfe")
    remove_pid(tmp_path)
    assert pid_file.read_bytes() == b"\xff\xfe"

    pid_file.write_text(str(os.getpid()))
    remove_pid(tmp_path)
    assert not pid_file.exists()
