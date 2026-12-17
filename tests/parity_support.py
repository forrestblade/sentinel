"""Helpers shared by the Python parity tests.

The fixtures live in tests/parity/ and are read by the Rust harness
(tests/parity.rs) as well, so keep the matching rules here and there in step.
"""

import contextlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import yaml

PARITY_DIR = Path(__file__).parent / "parity"
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


def load_scenarios() -> list[dict]:
    return json.loads((PARITY_DIR / "scenarios.json").read_text(encoding="utf-8"))["scenarios"]


def write_config(tmp_path: Path, port: int | None = None) -> tuple[Path, Path]:
    """Write the shared config with a fresh data dir. Returns (config_path, data_dir)."""
    raw = yaml.safe_load((PARITY_DIR / "sentinel.yaml").read_text(encoding="utf-8"))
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
    text = path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def session_chain_paths(data_dir: Path) -> dict[str, Path]:
    """Map session key to its receipt log, from data_dir/sessions.jsonl."""
    index = data_dir / "sessions.jsonl"
    paths: dict[str, Path] = {}
    if index.exists():
        for line in index.read_text(encoding="utf-8").splitlines():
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


# --- Tampering ---------------------------------------------------------------

TAMPER_KINDS = ["edit_tool_name", "edit_input_hash", "delete_receipt", "swap_receipts"]


def tamper(lines: list[str], kind: str) -> list[str]:
    """Return a copy of a chain's lines with one change an attacker might make.

    The chain needs at least three receipts. Receipt 1 is the one touched.
    """
    assert len(lines) >= 3, "tampering needs a chain of at least three receipts"
    lines = list(lines)
    if kind == "edit_tool_name":
        receipt = json.loads(lines[1])
        receipt["tool_name"] = "rm" if receipt["tool_name"] != "rm" else "ls"
        lines[1] = json.dumps(receipt, separators=(",", ":"))
    elif kind == "edit_input_hash":
        receipt = json.loads(lines[1])
        receipt["tool_input_hash"] = "0" * 64
        lines[1] = json.dumps(receipt, separators=(",", ":"))
    elif kind == "delete_receipt":
        del lines[1]
    elif kind == "swap_receipts":
        lines[1], lines[2] = lines[2], lines[1]
    else:
        raise ValueError(kind)
    return lines


def chain_lines(path: Path) -> list[str]:
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


# --- Real server processes ---------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parent.parent


def python_cli() -> list[str]:
    return [sys.executable, "-m", "sentinel.cli"]


def find_rust_cli() -> list[str] | None:
    """The Rust binary: $SENTINEL_RUST_BIN, else build it with cargo (honours $CARGO_TARGET_DIR)."""
    explicit = os.environ.get("SENTINEL_RUST_BIN")
    if explicit:
        return [str((REPO_ROOT / explicit).resolve())]
    if shutil.which("cargo") is None:
        return None
    subprocess.run(
        ["cargo", "build", "--quiet", "--locked", "--bin", "sentinel"],
        cwd=REPO_ROOT, check=True, timeout=900,
    )
    target_dir = REPO_ROOT / os.environ.get("CARGO_TARGET_DIR", "target")
    binary = target_dir / "debug" / ("sentinel.exe" if os.name == "nt" else "sentinel")
    return [str(binary)]


def run_cli(cli: list[str], config_path: Path, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
    return subprocess.run(
        [*cli, "--config", str(config_path), *args],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=60,
    )


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def http(port: int, method: str, path: str, body: dict | None = None,
         raw_body: str | None = None) -> tuple[int, dict]:
    data = None
    headers = {}
    if method == "POST":
        data = (raw_body if raw_body is not None else json.dumps(body)).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


@contextlib.contextmanager
def running_server(cli: list[str], config_path: Path, port: int):
    """Start `sentinel start` in the foreground and always stop it again."""
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
    proc = subprocess.Popen(
        [*cli, "--config", str(config_path), "start", "--port", str(port)],
        cwd=REPO_ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 15
        while True:
            if proc.poll() is not None:
                raise RuntimeError(f"server exited early: {proc.stderr.read().decode()}")
            try:
                if http(port, "GET", "/health")[0] == 200:
                    break
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise RuntimeError("server did not answer /health within 15 s")
            time.sleep(0.05)
        yield proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)
        if proc.stderr:
            proc.stderr.close()


def verify_chain_with(cli: list[str], chain_path: Path, key_dir: Path,
                      work_dir: Path) -> tuple[int, str]:
    """Run `sentinel verify` on any chain file by giving it a data dir of its own."""
    data_dir = work_dir / "data"
    shutil.copytree(key_dir, data_dir / "keys")
    shutil.copyfile(chain_path, data_dir / "receipts.jsonl")
    config_path = work_dir / "sentinel.yaml"
    config_path.write_text(
        (PARITY_DIR / "sentinel.yaml").read_text(encoding="utf-8").replace(
            "  port: 9800\n", f"  port: 9800\n  data_dir: {json.dumps(str(data_dir))}\n"
        )
    )
    result = run_cli(cli, config_path, "verify")
    return result.returncode, (result.stdout + result.stderr).strip()
