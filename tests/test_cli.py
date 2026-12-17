"""The Python CLI on bad input: the error on stderr and exit code 1, like the
Rust CLI, not a Python traceback."""

import os
import re
import signal
import subprocess
import sys
import time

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
BAD_PIDS = ["abc", "0", "-5", "", "1.5", "+5", "2147483648", "4294967295", "99999999999",
            "00000000005", "9" * 5000]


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


# EPERM from os.kill(pid, 0) is a POSIX answer; on Windows the CLI asks
# OpenProcess and never calls os.kill.
posix_kill = pytest.mark.skipif(os.name == "nt", reason="Windows asks OpenProcess, not os.kill")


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


@posix_kill
def test_a_pid_it_may_not_signal_is_alive(not_permitted):
    """EPERM means the process exists; only ESRCH means it is gone."""
    from sentinel.cli import _is_process_running

    assert _is_process_running(1)
    assert not_permitted == [(1, 0)]


@posix_kill
def test_status_and_stop_leave_another_users_program_alone(tmp_path, not_permitted, monkeypatch):
    """Another user's live process is not stale: its command line decides,
    and one that is not a server is left alone, PID file and all."""
    monkeypatch.setattr("sentinel.cli._process_args", lambda pid: ["/sbin/launchd"])
    config, data = _initialised(tmp_path)
    pid_path = data / "sentinel.pid"
    pid_path.write_text("1\n")
    status = _run("--config", str(config), "status")
    assert status.exit_code == 0, status.output
    assert 'Server: unknown (PID 1 is "launchd"' in status.output
    stop = _run("--config", str(config), "stop")
    assert stop.exit_code == 0, stop.output
    assert stop.output == _left_alone(1, '"launchd"', pid_path)
    assert pid_path.exists()
    assert {sig for _, sig in not_permitted} == {0}, "a signal was sent, not only the check"


@posix_kill
def test_stop_keeps_the_pid_file_of_a_server_it_may_not_signal(tmp_path, not_permitted,
                                                               monkeypatch):
    """Another user's server: SIGTERM is refused, so it is still running.
    stop says so, exits 1 and keeps the PID file."""
    monkeypatch.setattr("sentinel.cli._process_args", lambda pid: ["sentinel", "start"])
    config, data = _initialised(tmp_path)
    pid_path = data / "sentinel.pid"
    pid_path.write_text("1\n")
    _assert_message(_run("--config", str(config), "stop"),
                    "Sentinel (PID 1) is running but stop could not signal it")
    assert pid_path.exists()
    assert not_permitted == [(1, 0), (1, signal.SIGTERM), (1, 0)]


@posix_kill
def test_start_refuses_a_pid_file_naming_another_users_server(tmp_path, not_permitted,
                                                              monkeypatch):
    monkeypatch.setattr("sentinel.cli._process_args", lambda pid: ["sentinel", "start"])
    config, data = _initialised(tmp_path)
    (data / "sentinel.pid").write_text("1\n")
    started = []
    monkeypatch.setattr("sentinel.server.run_server", lambda *args: started.append(args))
    _assert_message(_run("--config", str(config), "start"), "Sentinel already running (PID 1)")
    assert started == []
    assert (data / "sentinel.pid").exists()


@pytest.fixture
def bystander():
    """A live process that is not Sentinel, as after a reboot hands the PID
    in a stale PID file to another program."""
    import subprocess

    proc = subprocess.Popen(["sleep", "60"])
    yield proc
    proc.kill()
    proc.wait()


LOOP = "while :; do sleep 1; done"


@pytest.fixture
def posing_as():
    """Start `/bin/sh` with the given argv, so the process's command line is
    exactly that list. Every process is killed at the end."""
    import subprocess
    import time

    procs = []

    def start(*argv):
        proc = subprocess.Popen(list(argv), executable="/bin/sh")
        procs.append(proc)
        time.sleep(0.3)  # until the shell has started, the command line is not its own
        return proc

    yield start
    for proc in procs:
        proc.kill()
        proc.wait()


@pytest.fixture
def fake_server(posing_as):
    """A shell run as `sentinel ... start`: what a server's command line
    looks like, without serving anything."""
    return posing_as("sentinel", "-c", LOOP, "--config", "x.yaml", "start")


def _left_alone(pid, program, pid_path):
    return (f"Sentinel may still be running: PID {pid} is {program}, which does not look like a "
            f"Sentinel server. Left it and the PID file alone; delete {pid_path} if no Sentinel "
            "server is running.\n")


posix_only = pytest.mark.skipif(
    os.name == "nt", reason="needs /bin/sh or sleep, or a command line Windows does not read")


def _written_ago(path, secs):
    import time

    when = time.time() - secs
    os.utime(path, (when, when))


start_time_known = pytest.mark.skipif(sys.platform not in ("darwin", "linux"),
                                      reason="start times are read on macOS and Linux only")


@start_time_known
def test_a_pid_file_older_than_its_process_is_stale(tmp_path, bystander, monkeypatch):
    """The server writes its PID file after it starts, so a process that
    started clearly after the file was written did not write it (a reboot, or
    a kill that left the file). start, stop and status take the file for
    stale; the other program is not signalled."""
    import time

    config, data = _initialised(tmp_path)
    pid_path = data / "sentinel.pid"
    pid_path.write_text(f"{bystander.pid}\n")
    _written_ago(pid_path, 3600)
    status = _run("--config", str(config), "status")
    assert "Server: not running (stale PID)" in status.output

    started = []
    monkeypatch.setattr("sentinel.server.run_server", lambda *args: started.append(args))
    result = _run("--config", str(config), "start")
    assert result.exit_code == 0, result.output
    assert len(started) == 1
    assert not pid_path.exists()

    pid_path.write_text(f"{bystander.pid}\n")
    _written_ago(pid_path, 3600)
    stop = _run("--config", str(config), "stop")
    assert stop.exit_code == 0, stop.output
    assert stop.output == "Sentinel was not running (stale PID file).\n"
    assert not pid_path.exists()
    time.sleep(0.2)
    assert bystander.poll() is None, "another program was signalled"


@posix_only
def test_a_pid_file_written_just_before_its_process_is_left_alone(tmp_path, bystander):
    """File times can be a second or two coarse, so a process that started
    a moment after the file was written may still be a renamed server."""
    config, data = _initialised(tmp_path)
    pid_path = data / "sentinel.pid"
    pid_path.write_text(f"{bystander.pid}\n")
    _written_ago(pid_path, 1)
    stop = _run("--config", str(config), "stop")
    assert stop.output == _left_alone(bystander.pid, '"sleep"', pid_path)
    assert pid_path.exists()
    assert bystander.poll() is None


@start_time_known
def test_process_start_time_of_this_process_pid_1_and_none():
    import time

    from sentinel.cli import _process_start_time

    own = _process_start_time(os.getpid())
    assert own is not None and 0 <= time.time() - own < 600
    init = _process_start_time(1)
    assert init is not None and init <= own
    assert _process_start_time(2**31 - 1) is None


@start_time_known
def test_started_after_written_compares_with_the_pid_file_mtime(tmp_path):
    from sentinel.cli import _process_start_time, _started_after_written

    path = tmp_path / "sentinel.pid"
    path.write_text("1")
    started = _process_start_time(os.getpid())
    for before, stale in [(3, True), (1, False), (-60, False)]:
        os.utime(path, (started - before, started - before))
        assert _started_after_written(os.getpid(), path) is stale, before
    assert _started_after_written(os.getpid(), tmp_path / "none") is False


def test_linux_start_time_reads_field_22_after_the_name():
    """As the Rust test: the command name may hold spaces and a ')'. The
    tolerance is absolute: approx's default (relative 1e-6) is about 1700 s
    here and let field 23 pass."""
    from sentinel.cli import _linux_start_time

    stat = ("4242 (a) b (c) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 12345 1000 50 "
            "18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 3 0 0")
    proc_stat = "cpu  1 2 3\nbtime 1700000000\nprocesses 9\n"
    assert _linux_start_time(stat, proc_stat, 100) == pytest.approx(1_700_000_123.45, abs=1e-3)
    assert _linux_start_time(stat, proc_stat, 0) is None
    assert _linux_start_time(stat, "cpu 1 2 3\n", 100) is None
    assert _linux_start_time("4242 (a b c", proc_stat, 100) is None
    assert _linux_start_time("4242 (a) S 1 2", proc_stat, 100) is None


@posix_only
def test_stop_leaves_another_program_with_the_pid_alone(tmp_path, bystander):
    import time

    config, data = _initialised(tmp_path)
    pid = bystander.pid
    (data / "sentinel.pid").write_text(f"{pid}\n")
    result = _run("--config", str(config), "stop")
    assert result.exit_code == 0, result.output
    assert result.output == _left_alone(pid, '"sleep"', data / "sentinel.pid")
    time.sleep(0.2)
    assert bystander.poll() is None, "stop signalled another program"
    # From the command line alone another program and a renamed server look
    # the same, so the PID file stays.
    assert (data / "sentinel.pid").exists()


@posix_only
@pytest.mark.parametrize("arg0, script", [("sh", LOOP + "; : sentinel start"), ("python3", LOOP)])
def test_stop_leaves_a_shell_mentioning_sentinel_start_alone(tmp_path, posing_as, monkeypatch,
                                                             arg0, script):
    """Only argv[0], or the script after a Python interpreter, names the
    program; `ps` output split on spaces used to pass these."""
    signals = []
    monkeypatch.setattr("sentinel.cli._terminate_process", signals.append)
    config, data = _initialised(tmp_path)
    proc = posing_as(arg0, "-c", script, "sentinel", "start")
    (data / "sentinel.pid").write_text(f"{proc.pid}\n")
    result = _run("--config", str(config), "stop")
    assert result.exit_code == 0, result.output
    assert result.output == _left_alone(proc.pid, f'"{arg0}"', data / "sentinel.pid")
    assert signals == []
    assert (data / "sentinel.pid").exists()


@posix_only
def test_stop_keeps_the_pid_file_of_a_renamed_server(tmp_path, posing_as, monkeypatch):
    signals = []
    monkeypatch.setattr("sentinel.cli._terminate_process", signals.append)
    config, data = _initialised(tmp_path)
    proc = posing_as("/opt/bin/sentinel-server", "-c", LOOP, "--config", "x.yaml", "start")
    (data / "sentinel.pid").write_text(f"{proc.pid}\n")
    result = _run("--config", str(config), "stop")
    assert result.output == _left_alone(proc.pid, '"sentinel-server"', data / "sentinel.pid")
    assert signals == []
    assert (data / "sentinel.pid").exists(), "stop deleted the PID file of a live server"


@posix_only
def test_stop_signals_a_python_server_whose_paths_hold_spaces(tmp_path, posing_as, monkeypatch):
    """The console script runs as `python3 .../bin/sentinel start`, and its
    paths may hold spaces (`Application Support`)."""
    signals = []
    config, data = _initialised(tmp_path)

    def terminate(pid):
        signals.append(pid)
        (data / "sentinel.pid").unlink()  # as the server does on SIGTERM

    monkeypatch.setattr("sentinel.cli._terminate_process", terminate)
    bin_dir = tmp_path / "my venv" / "bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "sentinel").write_text(LOOP + "\n")
    proc = posing_as(str(bin_dir / "python3"), str(bin_dir / "sentinel"), "--config", "a b.yaml",
                     "start")
    (data / "sentinel.pid").write_text(f"{proc.pid}\n")
    result = _run("--config", str(config), "stop")
    assert result.output == f"Sentinel stopped (PID {proc.pid}).\n"
    assert signals == [proc.pid]
    assert not (data / "sentinel.pid").exists()


@posix_only
def test_process_args_keeps_spaces_inside_arguments(posing_as):
    """macOS's `ps` joins the arguments with spaces; they are read whole."""
    from sentinel.cli import _process_args
    proc = posing_as("/bin/sh", "-c", "sleep 30; : a b", "x", "c d")
    assert _process_args(proc.pid) == ["/bin/sh", "-c", "sleep 30; : a b", "x", "c d"]


def test_procargs2_gives_the_arguments_whole():
    from sentinel.cli import _parse_procargs2
    raw = (3).to_bytes(4, sys.byteorder) + b"/bin/sh\0\0\0\0sh\0-c\0a b; c\0HOME=/x\0"
    assert _parse_procargs2(raw) == ["sh", "-c", "a b; c"]
    assert _parse_procargs2(raw[:2]) is None
    assert _parse_procargs2(raw[:14]) is None


@posix_only
def test_status_names_another_program_with_the_pid(tmp_path, bystander):
    config, data = _initialised(tmp_path)
    pid = bystander.pid
    (data / "sentinel.pid").write_text(f"{pid}\n")
    result = _run("--config", str(config), "status")
    assert result.exit_code == 0, result.output
    assert (f'Server: unknown (PID {pid} is "sleep", which does not look like a Sentinel '
            "server)") in result.output


@posix_only
def test_start_refuses_a_pid_file_naming_another_program(tmp_path, bystander, monkeypatch):
    """Another program and a renamed server look the same, so start leaves
    the PID file alone, as stop does; it used to write its own PID over it."""
    config, data = _initialised(tmp_path)
    pid_path = data / "sentinel.pid"
    pid_path.write_text(f"{bystander.pid}\n")
    started = []
    monkeypatch.setattr("sentinel.server.run_server", lambda *args: started.append(args))
    result = _run("--config", str(config), "start")
    _assert_message(result, f'Sentinel may already be running: PID {bystander.pid} is "sleep", '
                    "which does not look like a Sentinel server. Left it and the PID file "
                    f"alone; delete {pid_path} if no Sentinel server is running, then start "
                    "again.\n")
    assert started == []
    assert bystander.poll() is None
    assert pid_path.read_text() == f"{bystander.pid}\n"


def test_server_removes_only_its_own_pid_file(tmp_path, monkeypatch):
    """A server on its way out (here a failed bind) removes the PID file only
    while it still holds its own PID: another start may have written it."""
    from sentinel import server

    config, data = _initialised(tmp_path)
    pid_path = data / "sentinel.pid"

    def overwritten_then_bind_fails(*args, **kwargs):
        assert pid_path.read_text() == str(os.getpid())
        pid_path.write_text("12345")
        raise OSError(48, "Address already in use")

    monkeypatch.setattr(server.web, "run_app", overwritten_then_bind_fails)
    with pytest.raises(OSError):
        server.run_server(config)
    assert pid_path.read_text() == "12345"

    def bind_fails(*args, **kwargs):
        raise OSError(48, "Address already in use")

    monkeypatch.setattr(server.web, "run_app", bind_fails)
    with pytest.raises(OSError):
        server.run_server(config)
    assert not pid_path.exists()


@posix_only
def test_a_process_run_as_sentinel_start_counts_as_the_server(tmp_path, posing_as):
    config, data = _initialised(tmp_path)
    # It removes its PID file on SIGTERM, as a server does: under pytest the
    # shell stays a zombie that answers kill(pid, 0) until it is reaped.
    fake_server = posing_as("sentinel", "-c", f"trap 'rm -f {data}/sentinel.pid; exit' TERM; {LOOP}",
                            "--config", "x.yaml", "start")
    pid = fake_server.pid
    (data / "sentinel.pid").write_text(f"{pid}\n")
    status = _run("--config", str(config), "status")
    assert f"Server: running (PID {pid})" in status.output, status.output
    start = _run("--config", str(config), "start")
    _assert_message(start, f"Sentinel already running (PID {pid})")
    assert start.output == f"Sentinel already running (PID {pid})\n"
    stop = _run("--config", str(config), "stop")
    assert stop.output == f"Sentinel stopped (PID {pid}).\n"
    assert fake_server.wait(timeout=10) is not None


@pytest.mark.parametrize("command", [["sentinel", "start"], ["/usr/local/bin/sentinel", "start"],
                                     ["/v/bin/python3", "/v/bin/sentinel", "--config", "a", "start"],
                                     ["python", "-m", "sentinel.cli", "--config", "a", "start"],
                                     ["/Library/Frameworks/Python.framework/Python", "/v/sentinel",
                                      "start"],
                                     ["C:\\x\\sentinel.exe", "start"],
                                     ["python3.13.exe", "C:\\v\\sentinel", "start"]])
def test_server_commands(command):
    from sentinel.cli import _is_server_command
    assert _is_server_command(command)


@pytest.mark.parametrize("command", [[], ["sleep", "60"], ["sentinel", "stop"],
                                     ["start", "sentinel"], ["redis-sentinel", "start"],
                                     ["vim", "sentinel.yaml", "start"],
                                     ["bash", "-c", "sleep 1; sentinel start"],
                                     ["sh", "-c", "x", "sentinel", "start"],
                                     ["sh", "/v/bin/sentinel", "start"],
                                     ["python3", "-c", "x", "sentinel", "start"],
                                     ["python3", "-c", "x", "-m", "sentinel.cli", "start"],
                                     ["python3", "x.py", "-m", "sentinel.cli", "start"],
                                     ["pythonista", "/v/sentinel", "start"],
                                     ["python3", "-m", "http.server", "start"],
                                     ["python3", "-X", "sentinel.cli", "start"],
                                     ["uv", "run", "sentinel", "start"]])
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
    started = re.search(r"\(PID (\d+)\)", result.output)
    pid = int(started.group(1)) if started else None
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
        # Stop, then make sure the server is gone even if stop did not end it.
        stop = _run("--config", str(config), "stop")
        survived = pid is not None and not _child_ended(pid, timeout=10)
        if survived:
            os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))  # TerminateProcess on Windows
            _child_ended(pid, timeout=10)
    assert stop.exit_code == 0, stop.output
    assert not survived, f"the server (PID {pid}) was still running after stop"
    assert not (data / "sentinel.pid").exists()


def _serving(proc, port, pid_path, timeout=30):
    """Whether `proc`'s server writes its PID file and takes connections."""
    import socket

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and proc.poll() is None:
        if pid_path.exists() and pid_path.read_text().strip() == str(proc.pid):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                return True
            except OSError:
                pass
        time.sleep(0.1)
    return False


@posix_only
@pytest.mark.parametrize("name", ["SIGHUP", "SIGKILL", "SIGEMT"])
def test_a_server_ended_by_a_signal_it_does_not_handle_leaves_a_stale_pid_file(tmp_path, name):
    """SIGHUP (its terminal closed), SIGKILL and, where it exists (macOS),
    SIGEMT end the server on the spot, PID file in place; Node cannot handle
    SIGEMT at all. Status calls the file stale and the next start replaces it."""
    if not hasattr(signal, name):
        pytest.skip(f"no {name} here")
    number = getattr(signal, name)
    port = _free_port()
    config, data = _initialised_on(tmp_path, port)
    pid_path = data / "sentinel.pid"
    command = [sys.executable, "-m", "sentinel.cli", "--config", str(config), "start"]
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    # A suite started under nohup hands "ignore SIGHUP" down to its children;
    # the server must start with the default, or it never ends.
    default_hup = {"preexec_fn": lambda: signal.signal(signal.SIGHUP, signal.SIG_DFL)}
    first = subprocess.Popen(command, **quiet, **default_hup)
    second = None
    try:
        assert _serving(first, port, pid_path)
        os.kill(first.pid, number)
        assert first.wait(timeout=30) == -number
        assert pid_path.read_text().strip() == str(first.pid), (
            f"the server removed its PID file; if it handles {name} now, test it with SIGTERM")
        status = _run("--config", str(config), "status")
        assert "Server: not running (stale PID)" in status.output, status.output
        second = subprocess.Popen(command, **quiet)
        assert _serving(second, port, pid_path), "the next start did not replace the PID file"
    finally:
        for proc in (first, second):
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)


def _child_ended(pid, timeout):
    """Whether our child `pid` has exited, reaping it, within `timeout` s.
    Windows has no waitpid by PID; there the CLI's own check answers."""
    deadline = time.monotonic() + timeout
    while True:
        if os.name == "nt":
            from sentinel.cli import _is_process_running
            if not _is_process_running(pid):
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.05)
            continue
        try:
            if os.waitpid(pid, os.WNOHANG)[0] == pid:
                return True
        except ChildProcessError:  # already reaped
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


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


@pytest.mark.parametrize("command, message", [
    ("start", "Config not found: {config}\nRun 'sentinel init' first."),
    ("stop", "Config not found."),
    ("status", "Not initialized. Run 'sentinel init'."),
])
def test_missing_config_is_a_message_and_exit_1(tmp_path, command, message):
    config = tmp_path / "sentinel.yaml"
    result = _run("--config", str(config), command)
    assert result.exit_code == 1, result.output
    assert result.output == message.format(config=config) + "\n"


def test_stop_and_status_without_a_pid_file(tmp_path, no_signals):
    config, _ = _initialised(tmp_path)
    stop = _run("--config", str(config), "stop")
    assert stop.exit_code == 0, stop.output
    assert stop.output == "Sentinel is not running (no PID file).\n"
    status = _run("--config", str(config), "status")
    assert status.exit_code == 0, status.output
    assert status.output.startswith("Server: not running\n"), status.output
    assert no_signals == []


def test_pid_file_that_is_not_utf8_is_invalid(tmp_path, no_signals):
    config, data = _initialised(tmp_path)
    pid_path = data / "sentinel.pid"
    pid_path.write_bytes(b"\xff\xfe\n")
    status = _run("--config", str(config), "status")
    assert "Server: not running (invalid PID file)" in status.output, status.output
    _assert_message(_run("--config", str(config), "stop"),
                    'Invalid PID in PID file: "\ufffd\ufffd" (removed the file)')
    assert not pid_path.exists()
    assert no_signals == []


def test_the_largest_pid_is_checked_not_refused(tmp_path, no_signals):
    """2147483647 is the largest pid_t, so it is a PID to check (here gone),
    not an invalid PID file. Rust: stop_passes_the_largest_pid_to_kill (tests/cli.rs)."""
    config, data = _initialised(tmp_path)
    (data / "sentinel.pid").write_text("2147483647\n")
    result = _run("--config", str(config), "stop")
    assert result.exit_code == 0, result.output
    assert result.output == "Sentinel was not running (stale PID file).\n"
    assert no_signals == [2147483647]


@posix_only
def test_a_command_line_it_cannot_read_is_left_alone(tmp_path, monkeypatch):
    signals = []
    monkeypatch.setattr("sentinel.cli._is_process_running", lambda pid: True)
    monkeypatch.setattr("sentinel.cli._process_args", lambda pid: None)
    monkeypatch.setattr("sentinel.cli._terminate_process", signals.append)
    config, data = _initialised(tmp_path)
    pid_path = data / "sentinel.pid"
    pid_path.write_text("4242\n")
    program = "a program whose command line could not be read"
    status = _run("--config", str(config), "status")
    assert (f"Server: unknown (PID 4242 is {program}, which does not look like a Sentinel "
            "server)") in status.output, status.output
    stop = _run("--config", str(config), "stop")
    assert stop.output == _left_alone(4242, program, pid_path)
    assert signals == []
    assert pid_path.exists()


@posix_only
def test_stop_returns_once_the_server_has_exited(tmp_path, posing_as):
    """stop says "stopped", and the PID file is gone, only once the server has
    exited: a server waiting for its clients after SIGTERM still runs. This
    one takes about a second, then removes its PID file and exits."""
    config, data = _initialised(tmp_path)
    pid_path = data / "sentinel.pid"
    server = posing_as("sentinel", "-c", f"trap 'sleep 1; rm -f {pid_path}; exit' TERM; {LOOP}",
                       "--config", "x.yaml", "start")
    pid_path.write_text(f"{server.pid}\n")
    result = _run("--config", str(config), "stop")
    assert result.exit_code == 0, result.output
    assert result.output == f"Sentinel stopped (PID {server.pid}).\n"
    assert _child_ended(server.pid, timeout=0.5), "stop said stopped while the server still ran"
    assert not pid_path.exists()


@posix_only
def test_stop_keeps_the_pid_file_of_a_server_that_does_not_exit(tmp_path, posing_as):
    """A server that outlives the wait after SIGTERM is reported as still
    running, and its PID file is kept, not removed under it."""
    config, data = _initialised(tmp_path)
    pid_path = data / "sentinel.pid"
    server = posing_as("sentinel", "-c", f"trap '' TERM; {LOOP}", "--config", "x.yaml", "start")
    pid_path.write_text(f"{server.pid}\n")
    result = _run("--config", str(config), "stop")
    _assert_message(result, f"Sentinel (PID {server.pid}) is still running 10 s after SIGTERM; "
                            "left the PID file. Run stop again to signal it once more.")
    assert "stopped" not in result.output
    assert server.poll() is None
    assert pid_path.read_text() == f"{server.pid}\n"


def test_stop_keeps_a_pid_file_a_new_start_wrote_meanwhile(tmp_path, monkeypatch):
    """A start that wrote its own PID file after the stopped server removed its
    one keeps it: stop removes the file only while it holds the stopped PID."""
    from sentinel import cli as cli_module

    config, data = _initialised(tmp_path)
    pid_path = data / "sentinel.pid"
    pid_path.write_text("4242\n")
    monkeypatch.setattr(cli_module, "_server_check", lambda pid: cli_module.SENTINEL)
    monkeypatch.setattr(cli_module, "_is_process_running", lambda pid: True)
    # The server's exit and a new start, between stop's SIGTERM and its cleanup.
    monkeypatch.setattr(cli_module, "_terminate_process",
                        lambda pid: pid_path.write_text("99999\n"))
    result = _run("--config", str(config), "stop")
    assert result.exit_code == 0, result.output
    assert result.output == "Sentinel stopped (PID 4242).\n"
    assert pid_path.read_text() == "99999\n"


def test_stop_reports_a_server_gone_before_the_sigterm_as_stale(tmp_path, monkeypatch):
    """A server that exits between the check and the SIGTERM was not running:
    stop says so, not "stopped", and removes the stale PID file."""
    from sentinel import cli as cli_module

    def gone(pid):
        raise ProcessLookupError(3, "No such process")

    monkeypatch.setattr(cli_module, "_server_check", lambda pid: cli_module.SENTINEL)
    monkeypatch.setattr(cli_module, "_is_process_running", lambda pid: False)
    monkeypatch.setattr(cli_module, "_terminate_process", gone)
    config, data = _initialised(tmp_path)
    (data / "sentinel.pid").write_text("4242\n")
    result = _run("--config", str(config), "stop")
    assert result.exit_code == 0, result.output
    assert result.output == "Sentinel was not running (stale PID file).\n"
    assert not (data / "sentinel.pid").exists()


@pytest.mark.parametrize("error", [PermissionError(1, "Operation not permitted"),
                                   FileNotFoundError(2, "No such file: 'taskkill'"),
                                   subprocess.CalledProcessError(1, "taskkill")])
def test_stop_keeps_the_pid_file_when_its_signal_fails_and_the_server_lives(tmp_path,
                                                                           monkeypatch, error):
    """A SIGTERM or taskkill that fails while the process is still there
    (another user's server; no taskkill on Windows) is no stop and no stale
    file: stop exits 1 and keeps the PID file."""
    from sentinel import cli as cli_module

    def refused(pid):
        raise error

    monkeypatch.setattr(cli_module, "_server_check", lambda pid: cli_module.SENTINEL)
    monkeypatch.setattr(cli_module, "_terminate_process", refused)
    monkeypatch.setattr(cli_module, "_is_process_running", lambda pid: True)
    config, data = _initialised(tmp_path)
    (data / "sentinel.pid").write_text("4242\n")
    _assert_message(_run("--config", str(config), "stop"),
                    "Sentinel (PID 4242) is running but stop could not signal it")
    assert (data / "sentinel.pid").exists()


def test_stop_does_not_fail_when_the_server_removes_its_pid_file_first(tmp_path, monkeypatch):
    """On SIGTERM the server removes its own PID file, which can happen
    between stop's check and its own removal."""
    from sentinel import cli as cli_module

    config, data = _initialised(tmp_path)
    pid_path = data / "sentinel.pid"
    pid_path.write_text("4242\n")
    real_exists = type(pid_path).exists

    def server_exits(pid):
        pid_path.unlink()  # the server's own cleanup on SIGTERM
        # ... just after stop would have seen the file still there
        monkeypatch.setattr(type(pid_path), "exists",
                            lambda path: path == pid_path or real_exists(path))

    monkeypatch.setattr(cli_module, "_server_check", lambda pid: cli_module.SENTINEL)
    monkeypatch.setattr(cli_module, "_terminate_process", server_exits)
    result = _run("--config", str(config), "stop")
    assert result.exit_code == 0, result.output
    assert result.output == "Sentinel stopped (PID 4242).\n"


@pytest.fixture
def pid_file_vanishes(monkeypatch):
    """The PID file is gone by the time the CLI reads it, though an exists()
    just before still saw it: the server removes its own file as it exits,
    and that can fall between the two."""
    def make(pid_path):
        real_exists = type(pid_path).exists
        monkeypatch.setattr(type(pid_path), "exists",
                            lambda path: path == pid_path or real_exists(path))
    return make


def test_stop_takes_a_pid_file_gone_before_its_read_for_no_server(tmp_path, pid_file_vanishes):
    config, data = _initialised(tmp_path)
    pid_file_vanishes(data / "sentinel.pid")
    result = _run("--config", str(config), "stop")
    assert result.exit_code == 0, result.output
    assert result.output == "Sentinel is not running (no PID file).\n"


def test_status_takes_a_pid_file_gone_before_its_read_for_no_server(tmp_path, pid_file_vanishes):
    config, data = _initialised(tmp_path)
    pid_file_vanishes(data / "sentinel.pid")
    result = _run("--config", str(config), "status")
    assert result.exit_code == 0, result.output
    assert "Server: not running\n" in result.output


def test_start_takes_a_pid_file_gone_before_its_read_for_none(tmp_path, pid_file_vanishes,
                                                              monkeypatch):
    config, data = _initialised(tmp_path)
    pid_file_vanishes(data / "sentinel.pid")
    started = []
    monkeypatch.setattr("sentinel.server.run_server", lambda *args: started.append(args))
    result = _run("--config", str(config), "start")
    assert result.exit_code == 0, result.output
    assert len(started) == 1


def test_start_does_not_fail_when_a_stale_pid_file_goes_before_its_removal(tmp_path, monkeypatch):
    """A stale PID file can also go between start's read and its removal."""
    from sentinel import cli as cli_module

    config, data = _initialised(tmp_path)
    pid_path = data / "sentinel.pid"
    pid_path.write_text("4242\n")

    def gone(pid, path):
        pid_path.unlink()
        return cli_module.GONE

    monkeypatch.setattr(cli_module, "_check_pid_file", gone)
    started = []
    monkeypatch.setattr("sentinel.server.run_server", lambda *args: started.append(args))
    result = _run("--config", str(config), "start")
    assert result.exit_code == 0, result.output
    assert len(started) == 1


def test_stop_does_not_fail_when_an_invalid_pid_file_goes_before_its_removal(tmp_path,
                                                                             monkeypatch):
    config, data = _initialised(tmp_path)
    pid_path = data / "sentinel.pid"
    pid_path.write_text("abc\n")
    real_unlink = type(pid_path).unlink

    def unlink(path, missing_ok=False):
        if path == pid_path:
            real_unlink(path)  # someone else got there first
        return real_unlink(path, missing_ok=missing_ok)

    monkeypatch.setattr(type(pid_path), "unlink", unlink)
    _assert_message(_run("--config", str(config), "stop"), 'Invalid PID in PID file: "abc"')


def test_daemon_start_reports_a_server_that_does_not_answer(tmp_path, monkeypatch):
    """A background server still running but silent after the wait is
    reported as such (exit 0), not as one that exited. It runs in its own
    session, so closing the terminal does not end it."""
    from sentinel import cli as cli_module

    spawned = []

    class Silent:
        pid = 4242
        returncode = None

        def __init__(self, args, **kwargs):
            spawned.append(kwargs)

        def poll(self):
            return None

    monkeypatch.setattr(cli_module.subprocess, "Popen", Silent)
    monkeypatch.setattr(cli_module, "_port_in_use", lambda host, port: False)
    monkeypatch.setattr(cli_module, "_wait_for_daemon", lambda *args: False)
    config, _ = _initialised_on(tmp_path, 9811)
    result = _run("--config", str(config), "start", "--daemon")
    assert result.exit_code == 0, result.output
    assert result.output == ("Sentinel started in background (PID 4242) but is not answering "
                             "on 127.0.0.1:9811 after 15 s.\n")
    assert len(spawned) == 1
    assert spawned[0].items() >= cli_module._daemon_options().items()
    assert spawned[0]["stdin"] == cli_module.subprocess.DEVNULL


@pytest.mark.parametrize("name, options", [
    ("posix", {"start_new_session": True}),
    # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP: Windows ignores
    # start_new_session, and a child on the terminal's console ends with it.
    ("nt", {"creationflags": 0x00000008 | 0x00000200}),
])
def test_daemon_is_cut_off_from_the_terminal(monkeypatch, name, options):
    from sentinel import cli as cli_module

    monkeypatch.setattr(cli_module.os, "name", name)
    assert cli_module._daemon_options() == options


@pytest.mark.parametrize("given, expected", [
    ((None, None), ("127.0.0.1", 9812)),
    (("0.0.0.0", 9813), ("0.0.0.0", 9813)),
])
def test_server_binds_the_configured_address(tmp_path, monkeypatch, given, expected):
    """Without --host and --port the server takes them from the config;
    aiohttp's own default would listen on every interface at 8080."""
    from sentinel import server

    bound = []
    monkeypatch.setattr(server.web, "run_app",
                        lambda app, host, port, **kwargs: bound.append((host, port)))
    config, _ = _initialised_on(tmp_path, 9812)
    server.run_server(config, *given)
    assert bound == [expected]


@pytest.mark.parametrize("raw, expected", [
    ((0).to_bytes(4, sys.byteorder, signed=True) + b"/bin/sh\0\0sh\0", None),
    ((-1).to_bytes(4, sys.byteorder, signed=True) + b"/bin/sh\0\0sh\0", None),
    ((1).to_bytes(4, sys.byteorder) + b"/bin/sh", None),
    ((1).to_bytes(4, sys.byteorder) + b"/bin/sh\0\0\0", None),
    ((1).to_bytes(4, sys.byteorder) + b"\0\0sh\0", ["sh"]),
    ((2).to_bytes(4, sys.byteorder) + b"/bin/sh\0sh\0\xff\0", ["sh", "\ufffd"]),
])
def test_procargs2_edges(raw, expected):
    """No arguments, no end to the executable's path, no arguments after it,
    an empty path, bytes that are not UTF-8. Rust: parse_procargs2."""
    from sentinel.cli import _parse_procargs2
    assert _parse_procargs2(raw) == expected


@posix_only
def test_is_process_running_sends_no_signal(bystander):
    """os.kill(pid, 0) only asks; any other signal would hang up or end the
    server that status asks about."""
    import time

    from sentinel.cli import _is_process_running
    assert _is_process_running(bystander.pid)
    time.sleep(0.2)
    assert bystander.poll() is None, "the check signalled the process"


class _FakeKernel32:
    """kernel32 as _is_process_running uses it on Windows: OpenProcess gives
    a handle while the process object exists, which is also after it exited
    while someone (a Popen, its parent) still holds a handle to it."""

    def __init__(self, handle, exit_code, image=None):
        self.closed = []

        # Plain functions, not methods, so the code can set restype on them.
        def open_process(access, inherit, pid):
            return handle

        # exit_code None: the call fails.
        def get_exit_code_process(handle, code):
            if exit_code is None:
                return 0
            code._obj.value = exit_code
            return 1

        def close_handle(handle):
            self.closed.append(handle)

        # image None: the call fails.
        def query_full_process_image_name(handle, flags, buffer, size):
            if image is None:
                return 0
            buffer.value = image
            size._obj.value = len(image)
            return 1

        self.QueryFullProcessImageNameW = query_full_process_image_name

        self.OpenProcess = open_process
        self.GetExitCodeProcess = get_exit_code_process
        self.CloseHandle = close_handle


@pytest.mark.parametrize("handle, exit_code, running", [
    (0, None, False),       # no such process
    (88, 259, True),        # STILL_ACTIVE
    (88, 0, False),         # exited, a handle still open
    (88, 1, False),
    (88, None, True),       # the exit code cannot be read: the process is there
])
def test_windows_process_check_counts_an_exited_process_as_gone(monkeypatch, handle, exit_code,
                                                               running):
    import ctypes

    from sentinel import cli as cli_module

    kernel32 = _FakeKernel32(handle, exit_code)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: 87, raising=False)
    monkeypatch.setattr(cli_module.os, "name", "nt")
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kwargs: kernel32, raising=False)
    monkeypatch.setattr(ctypes, "windll", type("windll", (), {"kernel32": kernel32}),
                        raising=False)
    assert cli_module._is_process_running(4242) is running
    assert kernel32.closed == ([handle] if handle else [])


@pytest.mark.parametrize("last_error, running", [
    (87, False),    # ERROR_INVALID_PARAMETER: no process has the PID
    (5, True),      # ERROR_ACCESS_DENIED: another user's process, or a protected one
    (6, True),      # anything else cannot tell, so the process may be there
    (0, True),
])
def test_windows_process_check_counts_only_no_such_process_as_gone(monkeypatch, last_error,
                                                                   running):
    """OpenProcess also fails for a process this user may not open. Only
    ERROR_INVALID_PARAMETER means the PID is free; any other failure counts
    as alive, as EPERM does on macOS and Linux, so stop keeps the PID file
    and start does not take a running server's place."""
    import ctypes

    kernel32 = _FakeKernel32(0, None)
    cli_module = _fake_windows(monkeypatch, kernel32)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: last_error, raising=False)
    assert cli_module._is_process_running(4242) is running
    assert kernel32.closed == []


def _fake_windows(monkeypatch, kernel32):
    import ctypes

    from sentinel import cli as cli_module

    monkeypatch.setattr(cli_module.os, "name", "nt")
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kwargs: kernel32, raising=False)
    return cli_module


@pytest.mark.parametrize("image, check", [
    ("C:\\Program Files\\sentinel\\sentinel.exe", "sentinel"),
    ("C:\\Python313\\python.exe", "sentinel"),
    ("C:\\Windows\\notepad.exe", '"notepad.exe"'),
    # pythonw runs GUI programs too; a server started under it is left alone.
    ("C:\\Python313\\pythonw.exe", '"pythonw.exe"'),
    ("C:\\x\\sentinel-server.exe", '"sentinel-server.exe"'),
    (None, "a program whose command line could not be read"),
])
def test_windows_server_check_reads_the_image_name(monkeypatch, image, check):
    """Windows shows no command line here, but the image name: only
    Sentinel's binary or a Python interpreter is taken for the server, so
    stop never runs taskkill on another program that got the PID."""
    kernel32 = _FakeKernel32(88, 259, image)
    cli_module = _fake_windows(monkeypatch, kernel32)
    assert cli_module._server_check(4242) == check
    assert kernel32.closed == [88, 88]


@pytest.mark.skipif(os.name != "nt", reason="calls the real kernel32")
def test_windows_process_check_with_the_real_kernel32():
    """A live child is running; once it has exited it is gone, though its
    Popen still holds a handle to it, so OpenProcess still succeeds."""
    from sentinel.cli import _is_process_running

    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        assert _is_process_running(proc.pid)
    finally:
        proc.kill()
        proc.wait()
    # proc still holds its handle here (until it is collected).
    assert not _is_process_running(proc.pid)
    # A PID no process has: OpenProcess fails with ERROR_INVALID_PARAMETER,
    # the one failure that counts as gone. Windows PIDs are multiples of 4
    # and stay far below this one.
    assert not _is_process_running(2**31 - 4)


@pytest.mark.parametrize("last_error, output, kept", [
    (87, "Sentinel was not running (stale PID file).\n", False),
    (5, None, True),
])
def test_stop_on_windows_removes_the_pid_file_only_for_a_free_pid(tmp_path, monkeypatch,
                                                                    last_error, output, kept):
    """stop end to end with a faked kernel32 whose OpenProcess fails: only
    ERROR_INVALID_PARAMETER (87) makes the file stale; access denied (5)
    leaves it, signals nothing and exits 0. Faked only: the real kernel32
    test above is the one that runs on Windows."""
    import ctypes

    config, data = _initialised(tmp_path)
    pid_path = data / "sentinel.pid"
    pid_path.write_text("4242\n")
    signals = []
    kernel32 = _FakeKernel32(0, None)
    from sentinel import cli as cli_module

    # Windows only to the CLI's own checks: os.name "nt" for everything
    # would also make pathlib and click look for Windows paths.
    class NtOs:
        name = "nt"

        def __getattr__(self, attr):
            return getattr(os, attr)

    monkeypatch.setattr(cli_module, "os", NtOs())
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kwargs: kernel32, raising=False)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: last_error, raising=False)
    monkeypatch.setattr(cli_module, "_started_after_written", lambda pid, path: False)
    monkeypatch.setattr(cli_module, "_terminate_process", signals.append)
    result = _run("--config", str(config), "stop")
    assert result.exit_code == 0, result.output
    program = "a program whose command line could not be read"
    assert result.output == (output or _left_alone(4242, program, pid_path))
    assert pid_path.exists() is kept
    assert signals == []


def test_files_the_rust_side_wrote_are_read_as_utf8_whatever_the_locale(tmp_path):
    """The Rust server writes state.json and receipts unescaped, so a state or
    tool name outside ASCII lands in them as UTF-8. Python read both in the
    locale's encoding (cp1252 on a usual Windows): status failed or showed
    another name, and the FSM reset to its initial state. Run here under an
    ASCII locale, the nearest a Mac or Linux gets to that."""
    import json
    import subprocess

    data = tmp_path / "data"
    config = tmp_path / "sentinel.yaml"
    config.write_text(
        f"server: {{data_dir: '{data}'}}\n"
        "fsm: {initial_state: idle, states: {idle: {}, prüfen: {}}}\n", encoding="utf-8")
    assert _run("--config", str(config), "init", "--data-dir", str(data)).exit_code == 0
    state = {"current": "prüfen", "previous": "idle", "entered_at": 1.0, "transition_count": 1}
    (data / "state.json").write_bytes(json.dumps(state, ensure_ascii=False).encode("utf-8"))
    (data / "receipts.jsonl").write_bytes('{"tool_name":"lesen_ü"}\n'.encode("utf-8"))
    env = {**os.environ, "LC_ALL": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0",
           "PYTHONIOENCODING": "utf-8"}
    for command, line in [("status", "State:  prüfen"), ("status", "Chain:  1 receipts"),
                          ("state", "Current state: prüfen")]:
        result = subprocess.run([sys.executable, "-m", "sentinel.cli", "--config", str(config),
                                 command], capture_output=True, env=env, timeout=60)
        out = result.stdout.decode("utf-8") + result.stderr.decode("utf-8")
        assert result.returncode == 0, out
        assert line in out, out
    code = ("import sys; from pathlib import Path; from sentinel.config import load_config; "
            "from sentinel.fsm import SentinelFSM; c = load_config(Path(sys.argv[1])); "
            "print(SentinelFSM(c.fsm, Path(sys.argv[2])).get_state().current.encode())")
    result = subprocess.run([sys.executable, "-c", code, str(config), str(data / "state.json")],
                            capture_output=True, env=env, timeout=60)
    assert result.stdout.strip() == repr("prüfen".encode()).encode(), result
