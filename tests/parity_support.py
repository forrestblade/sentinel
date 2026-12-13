"""Helpers shared by the Python parity tests.

The fixtures live in tests/parity/ and are read by the Rust harness
(tests/parity.rs) as well, so keep the matching rules here and there in step.
"""

import json
import re
from pathlib import Path

import yaml

PARITY_DIR = Path(__file__).parent / "parity"
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


def load_scenarios() -> list[dict]:
    return json.loads((PARITY_DIR / "scenarios.json").read_text())["scenarios"]


def write_config(tmp_path: Path, port: int | None = None) -> tuple[Path, Path]:
    """Write the shared config with a fresh data dir. Returns (config_path, data_dir)."""
    raw = yaml.safe_load((PARITY_DIR / "sentinel.yaml").read_text())
    data_dir = tmp_path / "data"
    raw["server"]["data_dir"] = str(data_dir)
    if port is not None:
        raw["server"]["port"] = port
    config_path = tmp_path / "sentinel.yaml"
    config_path.write_text(yaml.safe_dump(raw))
    return config_path, data_dir


def assert_subset(expected, actual, where: str) -> None:
    """Every key in expected must be in actual with an equal value; dicts recurse, lists compare whole."""
    if isinstance(expected, dict):
        assert isinstance(actual, dict), f"{where}: expected an object, got {actual!r}"
        for key, value in expected.items():
            assert key in actual, f"{where}: missing key {key!r} in {actual!r}"
            assert_subset(value, actual[key], f"{where}.{key}")
    else:
        assert expected == actual, f"{where}: expected {expected!r}, got {actual!r}"


def check_response(step: dict, status: int, body: dict, where: str) -> None:
    expect = step["expect"]
    assert status == expect["status"], f"{where}: status {status}, body {body!r}"
    assert_subset(expect.get("json", {}), body, where)
    for key, prefix in expect.get("prefix", {}).items():
        assert str(body.get(key, "")).startswith(prefix), (
            f"{where}.{key}: {body.get(key)!r} does not start with {prefix!r}"
        )


def read_chain(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def session_chain_paths(data_dir: Path) -> dict[str, Path]:
    """Map session key to its receipt log, from data_dir/sessions.jsonl."""
    index = data_dir / "sessions.jsonl"
    paths: dict[str, Path] = {}
    if index.exists():
        for line in index.read_text().splitlines():
            if line.strip():
                entry = json.loads(line)
                paths[entry["key"]] = Path(entry["path"])
    return paths


def check_receipts(expected: list[dict], actual: list[dict], where: str) -> None:
    assert len(actual) == len(expected), (
        f"{where}: {len(actual)} receipts, expected {len(expected)}: "
        f"{[(r['tool_name'], r['event']) for r in actual]}"
    )
    for i, (want, got) in enumerate(zip(expected, actual)):
        here = f"{where}[{i}]"
        assert set(got) == {
            "id", "seq", "timestamp", "tool_name", "tool_input_hash", "tool_output_hash",
            "state", "prev_hash", "event", "signature",
        }, f"{here}: unexpected receipt fields {sorted(got)}"
        assert SHA256_HEX.match(got["tool_input_hash"]), f"{here}: bad input hash"
        assert SHA256_HEX.match(got["prev_hash"]), f"{here}: bad prev_hash"
        for key, value in want.items():
            if key == "tool_output_hash" and value == "*":
                assert got[key] is not None and SHA256_HEX.match(got[key]), f"{here}.{key}"
            else:
                assert got[key] == value, f"{here}.{key}: expected {value!r}, got {got[key]!r}"


def check_chains(scenario: dict, data_dir: Path) -> list[Path]:
    """Check the main and per-session chains against the scenario. Returns every chain path."""
    name = scenario["name"]
    main = data_dir / "receipts.jsonl"
    check_receipts(scenario["chain"], read_chain(main), f"{name}.chain")
    paths = [main] if main.exists() else []

    sessions = session_chain_paths(data_dir)
    expected_sessions = scenario.get("sessions", {})
    assert set(sessions) == set(expected_sessions), f"{name}: sessions {sorted(sessions)}"
    for key, receipts in expected_sessions.items():
        check_receipts(receipts, read_chain(sessions[key]), f"{name}.sessions[{key}]")
        paths.append(sessions[key])
    return paths
