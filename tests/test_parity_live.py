"""Run the shared scenarios against both servers as real processes, then cross-check
the chains they wrote with both `sentinel verify` commands.

Each server is set up by its own `sentinel init`, so this also checks that each
side loads the other's key files. Needs the Rust binary: $SENTINEL_RUST_BIN, or
cargo on PATH (the module builds target/debug/sentinel). Skipped otherwise.
Every server started here is stopped before the test that started it returns.
"""

import pytest

from tests.parity_support import (
    TAMPER_KINDS,
    chain_lines,
    check_chains,
    check_response,
    find_rust_cli,
    free_port,
    http,
    load_scenarios,
    python_cli,
    run_cli,
    running_server,
    tamper,
    verify_chain_with,
    write_config,
)

SCENARIOS = load_scenarios()
IMPLS = ["python", "rust"]
TAMPER_SOURCE = "planning_denies_writes"
STARTED: list = []  # the Popen of every server started here


@pytest.fixture(scope="module")
def clis():
    rust = find_rust_cli()
    if rust is None:
        pytest.skip("Rust binary not available: set SENTINEL_RUST_BIN or install cargo")
    return {"python": python_cli(), "rust": rust}


@pytest.fixture(scope="module")
def runs(clis, tmp_path_factory):
    """(impl, scenario name) -> (error or None, key dir, chain paths)."""
    results = {}
    for impl in IMPLS:
        for scenario in SCENARIOS:
            tmp_path = tmp_path_factory.mktemp(f"{impl}-{scenario['name']}")
            port = free_port()
            config_path, data_dir = write_config(tmp_path, port)
            error, paths = None, []
            try:
                init = run_cli(clis[impl], config_path, "init", "--data-dir", str(data_dir))
                assert init.returncode == 0, init.stdout + init.stderr
                with running_server(clis[impl], config_path, port) as proc:
                    STARTED.append(proc)
                    for i, step in enumerate(scenario["steps"]):
                        where = f"{impl} {scenario['name']} step {i} {step['method']} {step['path']}"
                        status, body = http(
                            port, step["method"], step["path"],
                            step.get("body"), step.get("raw_body"),
                        )
                        check_response(step, status, body, where)
                paths = check_chains(scenario, data_dir)
            except Exception as exc:  # reported by test_live_scenario
                error = exc
            results[(impl, scenario["name"])] = (error, data_dir / "keys", paths)
    return results


@pytest.mark.parametrize("scenario", [s["name"] for s in SCENARIOS])
@pytest.mark.parametrize("impl", IMPLS)
def test_live_scenario(runs, impl, scenario):
    error, _, _ = runs[(impl, scenario)]
    if error is not None:
        raise error


@pytest.mark.parametrize("verifier", IMPLS)
@pytest.mark.parametrize("writer", IMPLS)
def test_cli_verifies_every_chain(runs, clis, tmp_path, writer, verifier):
    checked = 0
    for scenario in SCENARIOS:
        error, key_dir, paths = runs[(writer, scenario["name"])]
        assert error is None, f"{writer} {scenario['name']} did not run: {error}"
        for n, path in enumerate(paths):
            code, output = verify_chain_with(
                clis[verifier], path, key_dir, tmp_path / f"{scenario['name']}-{n}"
            )
            receipts = len(chain_lines(path))
            assert code == 0, f"{writer} chain {path} failed {verifier} verify: {output}"
            assert output == f"Chain valid: {receipts} receipts verified", output
            checked += 1
    assert checked >= 8


@pytest.mark.parametrize("kind", TAMPER_KINDS)
@pytest.mark.parametrize("verifier", IMPLS)
@pytest.mark.parametrize("writer", IMPLS)
def test_cli_reports_tampered_chain(runs, clis, tmp_path, writer, verifier, kind):
    error, key_dir, paths = runs[(writer, TAMPER_SOURCE)]
    assert error is None, error
    tampered = tmp_path / "receipts.jsonl"
    tampered.write_text("\n".join(tamper(chain_lines(paths[0]), kind)) + "\n")

    code, output = verify_chain_with(clis[verifier], tampered, key_dir, tmp_path / "verify")
    assert code == 1, output
    assert output.startswith("CHAIN BROKEN at seq 1: Seq "), output


@pytest.mark.parametrize("first,second", [("python", "rust"), ("rust", "python")])
def test_server_takes_over_the_other_ones_data_dir(clis, tmp_path, first, second):
    """One server writes receipts and state, the other continues the same chain."""
    port = free_port()
    config_path, data_dir = write_config(tmp_path, port)
    assert run_cli(clis[first], config_path, "init", "--data-dir", str(data_dir)).returncode == 0

    with running_server(clis[first], config_path, port) as proc:
        STARTED.append(proc)
        assert http(port, "POST", "/transition", {"to_state": "developing"})[0] == 200
        assert http(port, "POST", "/gate", {"tool_name": "edit", "tool_input": {"path": "a"}})[0] == 200
        assert http(port, "POST", "/gate", {"tool_name": "bash", "tool_input": {"command": "npm test"}})[1]["state"] == "testing"

    with running_server(clis[second], config_path, port) as proc:
        STARTED.append(proc)
        status, state = http(port, "GET", "/state")
        assert (status, state["current"], state["transition_count"]) == (200, "testing", 2)
        status, body = http(port, "POST", "/gate", {"tool_name": "write", "tool_input": {}})
        assert (status, body["decision"]) == (200, "deny")
        status, body = http(port, "POST", "/receipt", {"tool_name": "read", "tool_input": {}, "tool_response": "x"})
        assert (status, body["chain_length"]) == (200, 5)

    for verifier in IMPLS:
        result = run_cli(clis[verifier], config_path, "verify")
        assert result.returncode == 0, f"{verifier}: {result.stdout}{result.stderr}"
        assert result.stdout.strip() == "Chain valid: 5 receipts verified"


def test_no_server_left_running(runs):
    """Runs last: every server process this module started has exited."""
    assert len(STARTED) >= len(IMPLS) * len(SCENARIOS)
    # poll(), not os.kill(pid, 0): the PID of a reaped server may belong to
    # another process by now, and on Windows os.kill(pid, 0) ends the process.
    for proc in STARTED:
        assert proc.poll() is not None, f"server {proc.pid} still running"
