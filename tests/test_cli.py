"""The Python CLI on bad input: the error on stderr and exit code 1, like the
Rust CLI, not a Python traceback."""

import os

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


# 2147483648 and up do not fit a pid_t; os.kill raised OverflowError.
BAD_PIDS = ["abc", "0", "-5", "", "1.5", "2147483648", "4294967295", "99999999999",
            "9" * 5000]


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


@pytest.fixture
def not_permitted(monkeypatch):
    """os.kill as for another user's process, such as PID 1: PermissionError.
    Patched, so the test never signals PID 1 even when run as root."""
    calls = []

    def kill(pid, sig):
        calls.append((pid, sig))
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr("sentinel.cli.os.kill", kill)
    return calls


def test_stop_reports_a_pid_it_may_not_signal_as_stale(tmp_path, not_permitted):
    config, data = _initialised(tmp_path)
    (data / "sentinel.pid").write_text("1\n")
    result = _run("--config", str(config), "stop")
    assert result.exit_code == 0, result.output
    assert "Sentinel was not running (stale PID file)." in result.output
    assert not (data / "sentinel.pid").exists()


def test_status_reports_a_pid_it_may_not_signal_as_stale(tmp_path, not_permitted):
    config, data = _initialised(tmp_path)
    (data / "sentinel.pid").write_text("1\n")
    result = _run("--config", str(config), "status")
    assert result.exit_code == 0, result.output
    assert "Server: not running (stale PID)" in result.output


def test_start_replaces_a_pid_file_naming_another_users_process(tmp_path, not_permitted,
                                                                 monkeypatch):
    config, data = _initialised(tmp_path)
    (data / "sentinel.pid").write_text("1\n")
    started = []
    monkeypatch.setattr("sentinel.server.run_server", lambda *args: started.append(args))
    result = _run("--config", str(config), "start")
    assert result.exit_code == 0, result.output
    assert len(started) == 1
    assert not (data / "sentinel.pid").exists()


@pytest.fixture
def bystander():
    """A live process that is not Sentinel, as after a reboot hands the PID
    in a stale PID file to another program."""
    import subprocess

    proc = subprocess.Popen(["sleep", "60"])
    yield proc
    proc.kill()
    proc.wait()


@pytest.fixture
def fake_server(tmp_path):
    """A shell script named `sentinel`, run as `sentinel start`: what a
    server's command line looks like, without serving anything."""
    import subprocess
    import time

    script = tmp_path / "fake-server" / "sentinel"
    script.parent.mkdir()
    script.write_text("#!/bin/sh\nwhile :; do sleep 1; done\n")
    script.chmod(0o755)
    proc = subprocess.Popen([str(script), "--config", "x.yaml", "start"])
    time.sleep(0.3)  # until the shell has started, the command line is not its own
    yield proc
    proc.kill()
    proc.wait()


posix_only = pytest.mark.skipif(os.name == "nt", reason="Windows keeps the old check")


@posix_only
def test_stop_leaves_another_program_with_the_pid_alone(tmp_path, bystander):
    import time

    config, data = _initialised(tmp_path)
    pid = bystander.pid
    (data / "sentinel.pid").write_text(f"{pid}\n")
    result = _run("--config", str(config), "stop")
    assert result.exit_code == 0, result.output
    assert result.output == (
        f'Sentinel was not running (stale PID file; PID {pid} is now "sleep", left alone).\n'
    )
    time.sleep(0.2)
    assert bystander.poll() is None, "stop signalled another program"
    assert not (data / "sentinel.pid").exists()


@posix_only
def test_status_names_another_program_with_the_pid(tmp_path, bystander):
    config, data = _initialised(tmp_path)
    pid = bystander.pid
    (data / "sentinel.pid").write_text(f"{pid}\n")
    result = _run("--config", str(config), "status")
    assert result.exit_code == 0, result.output
    assert f'Server: not running (stale PID; PID {pid} is now "sleep")' in result.output


@posix_only
def test_start_replaces_a_pid_file_naming_another_program(tmp_path, bystander, monkeypatch):
    config, data = _initialised(tmp_path)
    (data / "sentinel.pid").write_text(f"{bystander.pid}\n")
    started = []
    monkeypatch.setattr("sentinel.server.run_server", lambda *args: started.append(args))
    result = _run("--config", str(config), "start")
    assert result.exit_code == 0, result.output
    assert len(started) == 1
    assert bystander.poll() is None


@posix_only
def test_a_process_run_as_sentinel_start_counts_as_the_server(tmp_path, fake_server):
    config, data = _initialised(tmp_path)
    pid = fake_server.pid
    (data / "sentinel.pid").write_text(f"{pid}\n")
    status = _run("--config", str(config), "status")
    assert f"Server: running (PID {pid})" in status.output, status.output
    start = _run("--config", str(config), "start")
    _assert_message(start, f"Sentinel already running (PID {pid})")
    stop = _run("--config", str(config), "stop")
    assert stop.output == f"Sentinel stopped (PID {pid}).\n"
    assert fake_server.wait(timeout=10) is not None


@pytest.mark.parametrize("command", [["sentinel", "start"], ["/usr/local/bin/sentinel", "start"],
                                     ["/v/bin/python3", "/v/bin/sentinel", "--config", "a", "start"],
                                     ["python", "-m", "sentinel.cli", "--config", "a", "start"],
                                     ["C:\\x\\sentinel.exe", "start"]])
def test_server_commands(command):
    from sentinel.cli import _is_server_command
    assert _is_server_command(command)


@pytest.mark.parametrize("command", [[], ["sleep", "60"], ["sentinel", "stop"],
                                     ["start", "sentinel"], ["redis-sentinel", "start"],
                                     ["vim", "sentinel.yaml", "start"]])
def test_other_commands(command):
    from sentinel.cli import _is_server_command
    assert not _is_server_command(command)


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


def _free_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _initialised_on(tmp_path, port):
    config, data = _initialised(tmp_path)
    config.write_text(
        f"server: {{port: {port}, data_dir: '{data}'}}\n"
        "fsm: {initial_state: a, states: {a: {}}}\n"
    )
    return config, data


# The CLI drops its Popen of the still-running server on purpose; in a real
# run the process ends there, under pytest the GC reports it.
@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_daemon_start_returns_once_the_server_answers(tmp_path):
    import urllib.request

    port = _free_port()
    config, data = _initialised_on(tmp_path, port)
    result = _run("--config", str(config), "start", "--daemon")
    try:
        assert result.exit_code == 0, result.output
        assert "Sentinel started in background (PID " in result.output
        # The README runs `sentinel status` right after; it must see the server.
        status = _run("--config", str(config), "status")
        assert "Server: running (PID " in status.output, status.output
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}/health", timeout=2) as response:
            assert response.status == 200
    finally:
        assert _run("--config", str(config), "stop").exit_code == 0
    assert not (data / "sentinel.pid").exists()


def test_daemon_start_refuses_a_port_where_a_server_answers(tmp_path):
    """Another server answering /health on the port is not ours; before, the
    CLI said "started" because its own server had not died on bind yet."""
    import http.server
    import threading

    class Health(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status": "ok"}')

        def log_message(self, *args):
            pass

    other = http.server.HTTPServer(("127.0.0.1", 0), Health)
    port = other.server_address[1]
    thread = threading.Thread(target=other.serve_forever, daemon=True)
    thread.start()
    try:
        config, data = _initialised_on(tmp_path, port)
        result = _run("--config", str(config), "start", "--daemon")
    finally:
        other.shutdown()
        other.server_close()
    _assert_message(result, f"Port {port} on 127.0.0.1 is already in use")
    assert "Sentinel started" not in result.output
    assert not (data / "sentinel.pid").exists()


def test_daemon_start_reports_a_server_that_exits(tmp_path):
    port = _free_port()
    config, data = _initialised_on(tmp_path, port)
    # A taken port is refused before the start (test above); a bad key is
    # found only by the server.
    (data / "keys" / "sentinel.key").write_text("junk\n")
    result = _run("--config", str(config), "start", "--daemon")
    _assert_message(result, "Sentinel exited during start (exit code 1)")
    assert "without --daemon" in result.output
    assert not (data / "sentinel.pid").exists()
