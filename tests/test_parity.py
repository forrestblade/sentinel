"""Run the shared parity scenarios (tests/parity/scenarios.json) against the Python server.

tests/parity.rs runs the same file against the Rust server; tests/test_parity_live.py
runs it against both servers as real processes and cross-checks their receipt chains.
"""

import pytest

from sentinel.config import load_config
from sentinel.crypto import generate_keypair, load_private_key, load_public_key
from sentinel.receipt import ReceiptChain
from sentinel.server import create_app
from tests.parity_support import check_chains, check_response, load_scenarios, write_config

SCENARIOS = load_scenarios()


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s["name"] for s in SCENARIOS])
async def test_scenario(aiohttp_client, tmp_path, scenario):
    config_path, data_dir = write_config(tmp_path)
    generate_keypair(data_dir / "keys")
    client = await aiohttp_client(create_app(load_config(config_path)))

    for i, step in enumerate(scenario["steps"]):
        where = f"{scenario['name']} step {i} {step['method']} {step['path']}"
        if step["method"] == "GET":
            resp = await client.get(step["path"])
        elif "raw_body" in step:
            resp = await client.post(
                step["path"], data=step["raw_body"], headers={"Content-Type": "application/json"}
            )
        else:
            resp = await client.post(step["path"], json=step["body"])
        check_response(step, resp.status, await resp.json(), where)

    private_key = load_private_key(data_dir / "keys" / "sentinel.key")
    public_key = load_public_key(data_dir / "keys" / "sentinel.pub")
    for path in check_chains(scenario, data_dir):
        valid, _, message = ReceiptChain(path, private_key, public_key).verify_chain()
        assert valid, f"{scenario['name']}: {path}: {message}"
