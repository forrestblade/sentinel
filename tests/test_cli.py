"""The Python CLI on bad input: the error on stderr and exit code 1, like the
Rust CLI, not a Python traceback."""

import pytest
from click.testing import CliRunner

from sentinel.cli import cli


def _run(*args: str):
    return CliRunner().invoke(cli, list(args))


@pytest.mark.parametrize("command", [["verify"], ["audit"], ["state"]])
def test_broken_config_is_a_message_and_exit_1(tmp_path, command):
    config = tmp_path / "sentinel.yaml"
    config.write_text("fsm: {")
    result = _run("--config", str(config), *command)
    assert result.exit_code == 1, result.output
    assert "not valid YAML" in result.output
    assert isinstance(result.exception, SystemExit)


@pytest.mark.parametrize("command", [["verify"], ["audit"]])
def test_cut_off_last_receipt_is_a_message_and_exit_1(tmp_path, command):
    data = tmp_path / "data"
    config = tmp_path / "sentinel.yaml"
    config.write_text(
        f"server: {{data_dir: '{data}'}}\nfsm: {{initial_state: a, states: {{a: {{}}}}}}\n"
    )
    assert _run("--config", str(config), "init", "--data-dir", str(data)).exit_code == 0
    (data / "receipts.jsonl").write_text('{"seq": 0, "tool')
    result = _run("--config", str(config), *command)
    assert result.exit_code == 1, result.output
    assert "Failed to parse receipt tail" in result.output
    assert isinstance(result.exception, SystemExit)


def _initialised(tmp_path):
    data = tmp_path / "data"
    config = tmp_path / "sentinel.yaml"
    config.write_text(
        f"server: {{data_dir: '{data}'}}\nfsm: {{initial_state: a, states: {{a: {{}}}}}}\n"
    )
    assert _run("--config", str(config), "init", "--data-dir", str(data)).exit_code == 0
    return config, data


def _assert_message(result, text):
    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, SystemExit), result.exception
    assert text in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize("damage", ["missing", "not a key"])
@pytest.mark.parametrize("which", ["sentinel.key", "sentinel.pub"])
@pytest.mark.parametrize("command", ["verify", "audit"])
def test_bad_key_file_is_a_message_and_exit_1(tmp_path, command, which, damage):
    config, data = _initialised(tmp_path)
    (data / "receipts.jsonl").write_text("")
    key = data / "keys" / which
    if damage == "missing":
        key.unlink()
    else:
        key.write_text("junk\n")
    kind = "private" if which == "sentinel.key" else "public"
    _assert_message(_run("--config", str(config), command), f"Failed to read {kind} key: ")


BAD_PIDS = ["abc", "0", "-5", "", "1.5"]


@pytest.fixture
def no_signals(monkeypatch):
    """Record the PIDs the CLI would signal instead of signalling them: PID 0
    or a negative PID would signal a whole process group, pytest's included."""
    calls = []
    monkeypatch.setattr("sentinel.cli._terminate_process", calls.append)
    monkeypatch.setattr("sentinel.cli._is_process_running", lambda pid: calls.append(pid) or False)
    return calls


@pytest.mark.parametrize("pid", BAD_PIDS)
def test_stop_refuses_a_bad_pid_file(tmp_path, no_signals, pid):
    config, data = _initialised(tmp_path)
    (data / "sentinel.pid").write_text(pid + "\n")
    _assert_message(_run("--config", str(config), "stop"), f'Invalid PID in PID file: "{pid}"')
    assert no_signals == []
    assert not (data / "sentinel.pid").exists()


@pytest.mark.parametrize("pid", BAD_PIDS)
def test_status_reports_a_bad_pid_file(tmp_path, no_signals, pid):
    config, data = _initialised(tmp_path)
    (data / "sentinel.pid").write_text(pid + "\n")
    result = _run("--config", str(config), "status")
    assert result.exit_code == 0, result.output
    assert "Server: not running (invalid PID file)" in result.output
    assert no_signals == []


@pytest.mark.parametrize("pid", BAD_PIDS)
def test_start_replaces_a_bad_pid_file(tmp_path, no_signals, monkeypatch, pid):
    config, data = _initialised(tmp_path)
    (data / "sentinel.pid").write_text(pid + "\n")
    started = []
    monkeypatch.setattr("sentinel.server.run_server", lambda *args: started.append(args))
    result = _run("--config", str(config), "start")
    assert result.exit_code == 0, result.output
    assert len(started) == 1
    assert no_signals == []
    assert not (data / "sentinel.pid").exists()


@pytest.mark.parametrize("content", ["{", "[]", '{"previous": null}'])
@pytest.mark.parametrize("command", ["status", "state"])
def test_damaged_state_file_is_a_message_and_exit_1(tmp_path, command, content):
    config, data = _initialised(tmp_path)
    (data / "state.json").write_text(content)
    _assert_message(_run("--config", str(config), command), "Failed to read state: ")


def test_verify_counts_receipts_checked_not_last_seq(tmp_path):
    """The count is the number of receipts checked, not the last seq plus one,
    as in the Rust CLI (tests/cli.rs)."""
    from sentinel.crypto import load_private_key
    from tests.test_receipt import _signed_lines

    config, data = _initialised(tmp_path)
    private_key = load_private_key(data / "keys" / "sentinel.key")
    (data / "receipts.jsonl").write_text(_signed_lines(private_key, [5, 40]))
    result = _run("--config", str(config), "verify")
    assert result.exit_code == 0, result.output
    assert result.output == "Chain valid: 2 receipts verified\n"
