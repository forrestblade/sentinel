"""Sentinel CLI for managing the tool gating and receipt system."""

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import click

from sentinel.config import ConfigError, load_config
from sentinel.crypto import generate_keypair, load_private_key, load_public_key
from sentinel.receipt import ChainError, ReceiptChain

DEFAULT_CONFIG_DIR = Path.home() / ".config" / "sentinel"
DEFAULT_CONFIG_PATH = DEFAULT_CONFIG_DIR / "sentinel.yaml"
DEFAULT_DATA_DIR = DEFAULT_CONFIG_DIR / "data"


def _kernel32():
    """kernel32 with the argument types of the calls made here. Without them
    ctypes passes a handle as a C int, which masks a handle above 2**31 to
    the wrong value."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    return kernel32


PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
ERROR_INVALID_PARAMETER = 87


def _windows_image(pid: int) -> str | None:
    """The path of the program a Windows process runs (its image), or None
    when it cannot be read."""
    import ctypes
    from ctypes import wintypes

    kernel32 = _kernel32()
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        size = wintypes.DWORD(32768)
        buffer = ctypes.create_unicode_buffer(size.value)
        if not kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
            return None
        return buffer.value[:size.value]
    finally:
        kernel32.CloseHandle(handle)


def _is_process_running(pid: int) -> bool:
    """Return True if pid appears to be alive on POSIX or Windows."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel32 = _kernel32()
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            # Only a free PID gives ERROR_INVALID_PARAMETER. Access denied (another
            # user's or a protected process) or any other failure cannot tell,
            # so the process counts as alive, as EPERM does on POSIX.
            return ctypes.get_last_error() != ERROR_INVALID_PARAMETER
        # The process object outlives the process while anyone holds a handle
        # to it (its parent's Popen, say), so OpenProcess alone also finds a
        # process that has exited.
        try:
            code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return True
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        # Another user's process: it exists. Its command line decides
        # whether it is a server, as for any other.
        return True


def _process_args(pid: int) -> list[str] | None:
    """The command line of a process, argument by argument: /proc on Linux,
    sysctl KERN_PROCARGS2 on macOS. Elsewhere `ps` output split on spaces:
    an argument holding a space comes out in pieces, which can only make
    _is_server_command miss a server (then stop touches nothing), not take
    another program for one. None when it cannot be read."""
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        pass
    else:
        raw = raw.removesuffix(b"\0")
        return [a.decode(errors="replace") for a in raw.split(b"\0")] if raw else None
    if sys.platform == "darwin":
        return _macos_process_args(pid)
    try:
        out = subprocess.run(["ps", "-o", "args=", "-p", str(pid)], capture_output=True,
                             text=True, errors="replace", check=False)
    except OSError:
        return None
    args = out.stdout.split()
    return args if out.returncode == 0 and args else None


def _macos_process_args(pid: int) -> list[str] | None:
    """The arguments of a process from sysctl KERN_PROCARGS2: macOS's `ps`
    prints them joined with spaces, so they cannot be told apart there."""
    import ctypes

    libc = ctypes.CDLL(None)
    libc.sysctl.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
                            ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
    argmax = ctypes.c_int(0)
    size = ctypes.c_size_t(ctypes.sizeof(argmax))
    mib = (ctypes.c_int * 2)(1, 8)  # CTL_KERN, KERN_ARGMAX
    if libc.sysctl(mib, 2, ctypes.byref(argmax), ctypes.byref(size), None, 0) != 0:
        return None
    buffer = ctypes.create_string_buffer(argmax.value)
    size = ctypes.c_size_t(argmax.value)
    mib3 = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2
    if libc.sysctl(mib3, 3, buffer, ctypes.byref(size), None, 0) != 0:
        return None
    return _parse_procargs2(buffer.raw[:size.value])


def _parse_procargs2(raw: bytes) -> list[str] | None:
    """KERN_PROCARGS2's layout: argc as a native int, the executable's path,
    NUL padding, then argc NUL-terminated arguments (the environment after)."""
    if len(raw) < 4:
        return None
    argc = int.from_bytes(raw[:4], sys.byteorder, signed=True)
    rest = raw[4:]
    end = rest.find(b"\0")
    if argc <= 0 or end < 0:
        return None
    rest = rest[end:].lstrip(b"\0")
    args = [a.decode(errors="replace") for a in rest.split(b"\0")[:argc]]
    return args if rest and len(args) == argc else None


# How much later than the PID file's mtime a process must have started to
# count as another program. The server writes its file after it starts, so
# its own start is never later; the slack covers file times that are a second
# or two coarse (HFS+, FAT) and Linux's whole-second boot time.
START_SLACK = 2.0


def _started_after_written(pid: int, pid_path: Path) -> bool:
    """Whether the process started clearly after the PID file was written:
    then it is not the server that wrote it (the PID was reused, as after a
    reboot or a kill that left the file). False when either time is unknown."""
    try:
        written = pid_path.stat().st_mtime
    except OSError:
        return False
    started = _process_start_time(pid)
    return started is not None and started > written + START_SLACK


def _process_start_time(pid: int) -> float | None:
    """When the process started, in seconds since the epoch: sysctl
    KERN_PROC_PID on macOS, /proc on Linux, None elsewhere or when unknown."""
    if sys.platform == "darwin":
        return _macos_start_time(pid)
    if sys.platform == "linux":
        try:
            stat = Path(f"/proc/{pid}/stat").read_text(errors="replace")
            proc_stat = Path("/proc/stat").read_text(errors="replace")
        except OSError:
            return None
        return _linux_start_time(stat, proc_stat, os.sysconf("SC_CLK_TCK"))
    return None


def _macos_start_time(pid: int) -> float | None:
    """From a kinfo_proc (648 bytes on 64-bit macOS), which begins with
    p_starttime, a timeval. Unlike proc_pidinfo this also answers for other
    users' processes."""
    import ctypes

    libc = ctypes.CDLL(None)
    libc.sysctl.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
                            ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
    buffer = ctypes.create_string_buffer(1024)
    size = ctypes.c_size_t(len(buffer))
    mib = (ctypes.c_int * 4)(1, 14, 1, pid)  # CTL_KERN, KERN_PROC, KERN_PROC_PID
    # No such process leaves size at 0.
    if libc.sysctl(mib, 4, buffer, ctypes.byref(size), None, 0) != 0 or size.value < 648:
        return None
    secs = int.from_bytes(buffer.raw[:8], sys.byteorder, signed=True)
    micros = int.from_bytes(buffer.raw[8:12], sys.byteorder, signed=True)
    if secs <= 0 or not 0 <= micros < 1_000_000:
        return None
    return secs + micros / 1_000_000


def _linux_start_time(stat: str, proc_stat: str, ticks: int) -> float | None:
    """The start time from a /proc/<pid>/stat line (field 22, after the
    command name in parentheses, which may itself hold spaces and
    parentheses) and the `btime` line of /proc/stat."""
    end = stat.rfind(")")
    fields = stat[end + 1:].split() if end >= 0 else []
    boot = next((line[6:] for line in proc_stat.splitlines() if line.startswith("btime ")), None)
    try:
        start_ticks = int(fields[19])
        boot_secs = int(boot) if boot is not None else None
    except (IndexError, ValueError):
        return None
    if boot_secs is None or ticks <= 0:
        return None
    return boot_secs + start_ticks / ticks


def _program_name(arg: str) -> str:
    return arg.replace("\\", "/").rsplit("/", 1)[-1]


def _is_python(arg: str) -> bool:
    """`python`, `python3`, `python3.13`, `Python` (macOS framework builds),
    with or without a path or `.exe`."""
    name = _program_name(arg).lower().removesuffix(".exe")
    return name.startswith("python") and all(c.isdigit() or c == "." for c in name[6:])


def _is_server_command(args: list[str]) -> bool:
    """`sentinel ... start` (Rust), `python .../sentinel ... start` (this
    CLI's console script, run by its interpreter) or `python -m sentinel.cli
    ... start` (--daemon). Only argv[0], or argv[1] after a Python
    interpreter, names the program: `sh -c '... sentinel start'` is not it."""
    def is_sentinel(arg: str) -> bool:
        return _program_name(arg) in ("sentinel", "sentinel.exe")

    if args and is_sentinel(args[0]):
        rest = args[1:]
    elif len(args) >= 2 and _is_python(args[0]) and is_sentinel(args[1]):
        rest = args[2:]
    elif len(args) >= 3 and _is_python(args[0]) and args[1:3] == ["-m", "sentinel.cli"]:
        rest = args[3:]
    else:
        return False
    return "start" in rest


GONE = "gone"
SENTINEL = "sentinel"


def _server_check(pid: int) -> str:
    """What holds a PID from the PID file: GONE, SENTINEL, or a description
    of a program that does not look like Sentinel (it may still be a
    renamed server). After a reboot the PID can belong to any program, so
    only a process run as `sentinel ... start` counts as the server."""
    if not _is_process_running(pid):
        return GONE
    if os.name == "nt":
        # No command line here, but the image: Sentinel's binary, or the
        # Python interpreter a console script's launcher or --daemon starts.
        image = _windows_image(pid)
        if image is None:
            return "a program whose command line could not be read"
        name = _program_name(image)
        if name.lower() in ("sentinel.exe", "sentinel") or _is_python(name):
            return SENTINEL
        return f'"{name}"'
    args = _process_args(pid)
    if args is None:
        return "a program whose command line could not be read"
    if _is_server_command(args):
        return SENTINEL
    return f'"{_program_name(args[0])}"'


def _check_pid_file(pid: int, pid_path: Path) -> str:
    """_server_check, but GONE for a process that started after the PID file
    was written: it did not write it."""
    check = _server_check(pid)
    if check != GONE and _started_after_written(pid, pid_path):
        return GONE
    return check


DAEMON_START_TIMEOUT = 15.0


def _daemon_options() -> dict:
    """How the background server is cut off from this terminal, so closing
    it or Ctrl+C there does not end the server: its own session on POSIX.
    Windows ignores start_new_session; there it gets no console and its own
    process group."""
    if os.name == "nt":
        # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        return {"creationflags": 0x00000008 | 0x00000200}
    return {"start_new_session": True}


def _local_host(host: str) -> str:
    """The address to reach a server bound to host from this machine."""
    return "127.0.0.1" if host in ("0.0.0.0", "::", "") else host


def _port_in_use(host: str, port: int) -> bool:
    """True if something already accepts connections on host:port."""
    import socket

    try:
        with socket.create_connection((_local_host(host), port), timeout=1):
            return True
    except OSError:
        return False


def _wait_for_daemon(proc: subprocess.Popen, host: str, port: int, timeout: float) -> bool:
    """Wait until the background server answers /health. False if it exits first
    (port taken, bad keys) or does not answer within timeout seconds."""
    import time
    import urllib.request

    host = _local_host(host)
    url = f"http://{'[' + host + ']' if ':' in host else host}:{port}/health"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with opener.open(url, timeout=1) as response:
                if response.status == 200:
                    # Another server on the port answers too; ours would have died on bind.
                    time.sleep(0.2)
                    return proc.poll() is None
        except OSError:
            pass
        time.sleep(0.1)
    return False


class _UserError(Exception):
    """A problem with the user's files, printed as one line with exit code 1."""


PID_MAX = 2**31 - 1  # the largest pid_t


def _pid_file_text(pid_path: Path) -> str | None:
    """The PID file's text, stripped, or None when there is no PID file. A
    file that goes between an exists() check and this read counts as none:
    the server removes its own file as it exits, at any moment."""
    try:
        return pid_path.read_text(encoding="utf-8", errors="replace").strip()
    except FileNotFoundError:
        return None


def _parse_pid(text: str) -> int | None:
    """The PID in the PID file's text, or None unless it is a positive pid_t.

    PID 0 or a negative PID would signal a whole process group; os.kill
    raises OverflowError above PID_MAX."""
    if text.isascii() and text.isdigit() and len(text) <= 10 and 0 < int(text) <= PID_MAX:
        return int(text)
    return None


def _read_pid(pid_path: Path) -> int | None:
    """The PID in the PID file, or None when there is none or it is not valid."""
    text = _pid_file_text(pid_path)
    return None if text is None else _parse_pid(text)


def _pid_file_holds(pid_path: Path, pid: int) -> bool:
    try:
        return _read_pid(pid_path) == pid
    except OSError:
        return False


# How long `stop` waits for the server to exit after SIGTERM, as in the Rust
# CLI: the Rust server's grace for requests in flight, and some time to spare.
STOP_WAIT = 10.0


def _wait_until_gone(pid: int, pid_path: Path) -> bool:
    """Wait until the server has removed its PID file or the PID is gone, as
    long as STOP_WAIT. False if it is still running then."""
    deadline = time.monotonic() + STOP_WAIT
    while True:
        # The file first: the server removes it as it exits.
        if not _pid_file_holds(pid_path, pid) or not _is_process_running(pid):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


def _load_keys(key_dir: Path):
    try:
        private_key = load_private_key(key_dir / "sentinel.key")
    except (OSError, ValueError, TypeError) as e:
        raise _UserError(f"Failed to read private key: {e}") from e
    try:
        public_key = load_public_key(key_dir / "sentinel.pub")
    except (OSError, ValueError, TypeError) as e:
        raise _UserError(f"Failed to read public key: {e}") from e
    return private_key, public_key


def _read_state(state_path: Path) -> dict:
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
        if not isinstance(state, dict):
            raise ValueError("not a JSON object")
        for field in ("current", "transition_count"):
            if field not in state:
                raise ValueError(f"missing field '{field}'")
    except (OSError, ValueError) as e:
        raise _UserError(f"Failed to read state: {state_path}: {e}") from e
    return state


def _terminate_process(pid: int) -> None:
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        os.kill(pid, signal.SIGTERM)


EXAMPLE_CONFIG = """\
server:
  host: "127.0.0.1"
  port: 9800
  data_dir: "~/.config/sentinel/data"

fsm:
  initial_state: "idle"

  states:
    idle:
      description: "No active workflow"
      allowed_tools: [".*"]

    planning:
      description: "Read-only exploration"
      allowed_tools: ["read", "bash", "multi_tool_use\\\\.parallel"]

    developing:
      description: "Full tool access"
      allowed_tools: [".*"]

    testing:
      description: "Test execution only"
      allowed_tools: ["read", "bash", "multi_tool_use\\\\.parallel"]

    reviewing:
      description: "Read-only review"
      allowed_tools: ["read", "bash", "multi_tool_use\\\\.parallel"]

  transitions:
    - { from: idle, to: planning, trigger: manual }
    - { from: idle, to: developing, trigger: manual }
    - { from: planning, to: developing, trigger: manual }
    - from: developing
      to: testing
      trigger: bash
      guards:
        - field: command
          pattern: "^(pnpm|npm)\\\\s+test"
    - { from: testing, to: developing, trigger: manual }
    - { from: developing, to: reviewing, trigger: manual }
    - { from: reviewing, to: developing, trigger: manual }
    - { from: "*", to: idle, trigger: manual }
"""


class _Group(click.Group):
    """Prints a bad config or chain as its error message and exits 1, as the Rust CLI
    does, instead of a traceback."""

    def invoke(self, ctx: click.Context):
        try:
            return super().invoke(ctx)
        except (ConfigError, ChainError, _UserError) as e:
            click.echo(str(e), err=True)
            sys.exit(1)


@click.group(cls=_Group)
@click.option("--config", "config_path", type=click.Path(path_type=Path),
              default=DEFAULT_CONFIG_PATH, help="Path to sentinel.yaml")
@click.pass_context
def cli(ctx: click.Context, config_path: Path) -> None:
    """Sentinel: State-based tool gating & cryptographic receipts for pi."""
    ctx.ensure_object(dict)
    ctx.obj["config_path"] = config_path


@cli.command()
@click.option("--data-dir", type=click.Path(path_type=Path), default=DEFAULT_DATA_DIR)
@click.pass_context
def init(ctx: click.Context, data_dir: Path) -> None:
    """Initialize sentinel: generate keys, create config."""
    config_path = ctx.obj["config_path"]

    # Create config directory
    config_path.parent.mkdir(parents=True, exist_ok=True)

    # Write example config if it doesn't exist
    if not config_path.exists():
        config_path.write_text(EXAMPLE_CONFIG)
        click.echo(f"Created config: {config_path}")
    else:
        click.echo(f"Config already exists: {config_path}")

    # Generate keys
    key_dir = data_dir / "keys"
    if (key_dir / "sentinel.key").exists():
        click.echo(f"Keys already exist: {key_dir}")
    else:
        generate_keypair(key_dir)
        click.echo(f"Generated Ed25519 keypair: {key_dir}")

    # Create data directory
    data_dir.mkdir(parents=True, exist_ok=True)
    click.echo(f"Data directory: {data_dir}")
    click.echo("\nSentinel initialized. Run 'sentinel start' to begin.")


@cli.command()
@click.option("--host", default=None)
@click.option("--port", type=int, default=None)
@click.option("--daemon", is_flag=True, help="Run in background")
@click.pass_context
def start(ctx: click.Context, host: str | None, port: int | None, daemon: bool) -> None:
    """Start the sentinel HTTP server."""
    config_path = ctx.obj["config_path"]
    if not config_path.exists():
        click.echo(f"Config not found: {config_path}\nRun 'sentinel init' first.", err=True)
        sys.exit(1)

    config = load_config(config_path)
    pid_path = config.server.data_dir / "sentinel.pid"

    text = _pid_file_text(pid_path)
    if text is not None:
        pid = _parse_pid(text)
        check = _check_pid_file(pid, pid_path) if pid is not None else GONE
        if check == SENTINEL:
            click.echo(f"Sentinel already running (PID {pid})", err=True)
            sys.exit(1)
        if check != GONE:
            # It may be a server whose binary has another name: touch nothing.
            raise _UserError(f"Sentinel may already be running: PID {pid} is {check}, which does "
                             "not look like a Sentinel server. Left it and the PID file alone; "
                             f"delete {pid_path} if no Sentinel server is running, then start "
                             "again.")
        pid_path.unlink(missing_ok=True)

    if daemon:
        h = host or config.server.host
        p = port or config.server.port
        # Whatever answers there, /health included, would pass for our server.
        if _port_in_use(h, p):
            raise _UserError(f"Port {p} on {_local_host(h)} is already in use; "
                             "stop the server there or pick another with --port.")
        proc = subprocess.Popen(
            [sys.executable, "-m", "sentinel.cli", "--config", str(config_path), "start",
             "--host", h, "--port", str(p)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            **_daemon_options(),
        )
        if not _wait_for_daemon(proc, h, p, DAEMON_START_TIMEOUT):
            if proc.poll() is not None:
                raise _UserError(
                    f"Sentinel exited during start (exit code {proc.returncode}). "
                    "Run 'sentinel start' without --daemon to see why."
                )
            click.echo(
                f"Sentinel started in background (PID {proc.pid}) but is not answering "
                f"on {h}:{p} after {DAEMON_START_TIMEOUT:g} s.",
                err=True,
            )
            return
        click.echo(f"Sentinel started in background (PID {proc.pid}) on {h}:{p}")
    else:
        from sentinel.server import run_server
        run_server(config_path, host, port)


@cli.command()
@click.pass_context
def stop(ctx: click.Context) -> None:
    """Stop the running sentinel server."""
    config_path = ctx.obj["config_path"]
    if not config_path.exists():
        click.echo("Config not found.", err=True)
        sys.exit(1)

    config = load_config(config_path)
    pid_path = config.server.data_dir / "sentinel.pid"

    text = _pid_file_text(pid_path)
    if text is None:
        click.echo("Sentinel is not running (no PID file).")
        return

    pid = _parse_pid(text)
    if pid is None:
        pid_path.unlink(missing_ok=True)
        raise _UserError(f'Invalid PID in PID file: "{text}" (removed the file)')
    check = _check_pid_file(pid, pid_path)
    if check not in (SENTINEL, GONE):
        # It may be a server whose binary has another name: touch nothing.
        click.echo(f"Sentinel may still be running: PID {pid} is {check}, which does not look "
                   f"like a Sentinel server. Left it and the PID file alone; delete {pid_path} "
                   "if no Sentinel server is running.")
        return
    stopped = False
    if check == SENTINEL:
        try:
            _terminate_process(pid)
            stopped = True
        except (OSError, subprocess.CalledProcessError):
            # Gone in the meantime, or still there and not ours to signal
            # (another user's server, or no taskkill on Windows).
            if _is_process_running(pid):
                raise _UserError(f"Sentinel (PID {pid}) is running but stop could not signal "
                                 "it; it may be another user's. Left the PID file.") from None
    if stopped and not _wait_until_gone(pid, pid_path):
        raise _UserError(f"Sentinel (PID {pid}) is still running {STOP_WAIT:g} s after SIGTERM; "
                         "left the PID file. Run stop again to signal it once more.")
    # The server removes its own file on SIGTERM, perhaps right now; a start
    # since then may have written its own.
    if _pid_file_holds(pid_path, pid):
        pid_path.unlink(missing_ok=True)
    if stopped:
        click.echo(f"Sentinel stopped (PID {pid}).")
    else:
        click.echo("Sentinel was not running (stale PID file).")


@cli.command()
@click.pass_context
def status(ctx: click.Context) -> None:
    """Show sentinel status: server, FSM state, chain length."""
    config_path = ctx.obj["config_path"]
    if not config_path.exists():
        click.echo("Not initialized. Run 'sentinel init'.", err=True)
        sys.exit(1)

    config = load_config(config_path)
    data_dir = config.server.data_dir

    # Server status
    pid_path = data_dir / "sentinel.pid"
    text = _pid_file_text(pid_path)
    if text is not None:
        pid = _parse_pid(text)
        if pid is None:
            click.echo("Server: not running (invalid PID file)")
        elif (check := _check_pid_file(pid, pid_path)) == SENTINEL:
            click.echo(f"Server: running (PID {pid}) on {config.server.host}:{config.server.port}")
        elif check == GONE:
            click.echo("Server: not running (stale PID)")
        else:
            click.echo(f"Server: unknown (PID {pid} is {check}, which does not look like a "
                       "Sentinel server)")
    else:
        click.echo("Server: not running")

    # FSM state
    state_path = data_dir / "state.json"
    if state_path.exists():
        state = _read_state(state_path)
        click.echo(f"State:  {state['current']}")
        if state.get("previous"):
            click.echo(f"  Previous: {state['previous']}")
        click.echo(f"  Transitions: {state['transition_count']}")
    else:
        click.echo("State:  not initialized")

    # Chain
    chain_path = data_dir / "receipts.jsonl"
    if chain_path.exists():
        with open(chain_path, encoding="utf-8", errors="replace") as chain_file:
            count = sum(1 for line in chain_file if line.strip())
        click.echo(f"Chain:  {count} receipts")
    else:
        click.echo("Chain:  empty")


@cli.command()
@click.pass_context
def state(ctx: click.Context) -> None:
    """Show detailed FSM state info."""
    config_path = ctx.obj["config_path"]
    config = load_config(config_path)

    state_path = config.server.data_dir / "state.json"
    if not state_path.exists():
        click.echo("FSM not initialized.")
        return

    fsm_state = _read_state(state_path)
    state_config = config.fsm.states.get(fsm_state["current"])

    click.echo(f"Current state: {fsm_state['current']}")
    if state_config:
        click.echo(f"Description:   {state_config.description}")
        click.echo(f"Allowed tools: {', '.join(state_config.allowed_tools)}")
    click.echo(f"Previous:      {fsm_state.get('previous', 'None')}")
    click.echo(f"Transitions:   {fsm_state['transition_count']}")

    # Show available transitions
    current = fsm_state["current"]
    available = [t for t in config.fsm.transitions
                 if t.from_state == "*" or t.from_state == current]
    if available:
        click.echo("\nAvailable transitions:")
        for t in available:
            guard_info = ""
            if t.guards:
                guard_info = f" (guards: {', '.join(g.field + '~' + g.pattern for g in t.guards)})"
            click.echo(f"  -> {t.to_state} [trigger: {t.trigger}]{guard_info}")


@cli.command()
@click.argument("state_name")
@click.option("--reason", default="", help="Reason for transition")
@click.pass_context
def transition(ctx: click.Context, state_name: str, reason: str) -> None:
    """Manually transition to a new state."""
    import urllib.request

    config_path = ctx.obj["config_path"]
    config = load_config(config_path)

    url = f"http://{config.server.host}:{config.server.port}/transition"
    payload = json.dumps({"to_state": state_name, "reason": reason}).encode()

    try:
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read())
            click.echo(f"{data['previous']} -> {data['current']}")
    except Exception as e:
        click.echo(f"Failed to transition (is server running?): {e}", err=True)
        sys.exit(1)


@cli.command()
@click.pass_context
def verify(ctx: click.Context) -> None:
    """Verify the receipt chain integrity."""
    config_path = ctx.obj["config_path"]
    config = load_config(config_path)
    data_dir = config.server.data_dir

    chain_path = data_dir / "receipts.jsonl"
    if not chain_path.exists():
        click.echo("No receipt chain found.")
        return

    private_key, public_key = _load_keys(data_dir / "keys")

    chain = ReceiptChain(chain_path, private_key, public_key)
    check = chain.check_chain()

    if check.valid:
        click.echo(f"Chain valid: {check.checked} receipts verified")
    else:
        click.echo(f"CHAIN BROKEN at seq {check.last_seq + 1}: {check.message}", err=True)
        sys.exit(1)


@cli.command()
@click.option("--tool", "tool_name", default=None, help="Filter by tool name")
@click.option("--state", "state_filter", default=None, help="Filter by state")
@click.option("--event", default=None, help="Filter by event type")
@click.option("--limit", "-n", default=20, help="Number of receipts to show")
@click.pass_context
def audit(ctx: click.Context, tool_name: str | None, state_filter: str | None,
          event: str | None, limit: int) -> None:
    """View the receipt audit trail."""
    config_path = ctx.obj["config_path"]
    config = load_config(config_path)
    data_dir = config.server.data_dir

    chain_path = data_dir / "receipts.jsonl"
    if not chain_path.exists():
        click.echo("No receipts.")
        return

    private_key, public_key = _load_keys(data_dir / "keys")

    chain = ReceiptChain(chain_path, private_key, public_key)
    receipts = chain.get_receipts(tool_name=tool_name, state=state_filter, event=event, limit=limit)

    if not receipts:
        click.echo("No matching receipts.")
        return

    for r in receipts:
        sig_short = r.signature[:12] + "..."
        click.echo(
            f"[{r.seq:04d}] {r.id}  {r.event:<14} "
            f"{r.tool_name:<20} state={r.state:<12} sig={sig_short}"
        )


if __name__ == "__main__":
    cli()
