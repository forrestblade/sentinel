# Sentinel

[![CI](https://github.com/forrestblade/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/forrestblade/sentinel/actions/workflows/ci.yml)

State-based tool gating and signed, hash-chained receipts for the [pi](https://pi.dev/) coding agent.

Sentinel is a small HTTP server on `127.0.0.1:9800`. A pi extension asks it before every tool call whether the tool is allowed in the current workflow state, and tells it about every result. The server decides with a finite state machine (FSM) configured in YAML, not with a prompt, and writes each decision and result as a receipt: Ed25519-signed and linked to the previous one by SHA-256, so later edits, deletions and reordering show up.

There are two implementations of the same server and CLI, Python (`sentinel/`) and Rust (`src/`). They read the same config, write the same files and verify each other's receipts as long as signed text holds only ASCII characters other than DEL (U+007F). Which one is the main one is still [open](docs/open-questions.md#1-which-implementation-is-the-main-one).

```text
pi tool call
  → extension: POST /gate     → allow or deny, receipt "gate_allow" / "gate_deny"
  → tool runs (if allowed)
  → extension: POST /receipt  → receipt "post_receipt" with input and output hashes
```

- Deterministic allow/deny from regex allowlists per state
- Transitions by hand, or triggered by a tool call whose input matches guards
- One receipt chain per pi session, verified with `sentinel verify`
- Fails open: if the server is down, pi keeps working without receipts

## Quick start: Python

Python 3.12 or newer.

```bash
git clone https://github.com/forrestblade/sentinel.git
cd sentinel
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
sentinel init              # config, Ed25519 keys, data dir under ~/.config/sentinel
sentinel start --daemon
sentinel status
```

## Quick start: Rust

A Rust toolchain from [rustup](https://rustup.rs/); `rust-toolchain.toml` selects stable.

```bash
git clone https://github.com/forrestblade/sentinel.git
cd sentinel
cargo build --release
./target/release/sentinel init
./target/release/sentinel start    # foreground; there is no --daemon
```

In a second terminal, `./target/release/sentinel status`. To have it on `PATH` as `sentinel`, run `cargo install --path .`; note that the Python install also provides a `sentinel` command.

## Try it without pi

With either server running:

```bash
curl -s -X POST http://127.0.0.1:9800/gate -H 'content-type: application/json' \
  -d '{"tool_name": "read", "tool_input": {"path": "README.md"}}'
sentinel transition planning
curl -s -X POST http://127.0.0.1:9800/gate -H 'content-type: application/json' \
  -d '{"tool_name": "write", "tool_input": {"path": "x.txt"}}'      # "decision": "deny"
sentinel audit -n 5
sentinel verify            # Chain valid: 3 receipts verified
sentinel stop
```

## Use it with pi

```bash
mkdir -p ~/.pi/agent/extensions/sentinel
cp pi-extension/index.ts ~/.pi/agent/extensions/sentinel/index.ts
```

Start pi, or `/reload` in a running session. The extension starts the server if it is not running, opens a receipt chain for the session, moves the FSM between states it guesses from your prompt and the tool calls, gates every call and records every result. Set `SENTINEL_COMMAND` to the Rust binary to auto-start that one. Details, including how the automatic state changes interact with gating: [docs/pi-extension.md](docs/pi-extension.md).

## Documentation

- [Configuration](docs/configuration.md): states, allowlists, transitions, guards
- [Receipts](docs/receipts.md): format, signing, verifying (also with only the public key), what they prove
- [pi extension](docs/pi-extension.md): events, state guesses, commands, environment variables
- [Python and Rust](docs/python-and-rust.md): what they share, parity tests, where they differ
- [Open questions](docs/open-questions.md): behaviour that works but has not been decided on

## CLI

`--config <path>` goes before the subcommand (default `~/.config/sentinel/sentinel.yaml`).

```text
sentinel init [--data-dir DIR]     # write config if missing, generate keys if missing
sentinel start [--host H] [--port P] [--daemon]   # --daemon: Python only; returns once the server answers
sentinel stop                      # stop the server from sentinel.pid
sentinel status                    # server, FSM state, length of receipts.jsonl
sentinel state                     # current state, allowed tools, transitions
sentinel transition STATE [--reason TEXT]
sentinel verify                    # verify data_dir/receipts.jsonl
sentinel audit [-n 20] [--tool NAME] [--state NAME] [--event NAME]
```

`stop` signals the PID in `sentinel.pid` only when that process's command line starts with a program named `sentinel` (or a Python interpreter running the `sentinel` script or `-m sentinel.cli`) and has `start` after it. After a reboot the PID may belong to another program. If that process started more than 2 seconds after the PID file was written, it did not write it: `start` replaces the file, `stop` removes it without signalling anything and `status` says stale (macOS and Linux, which tell a process's start time). Otherwise, since a server binary under another name looks the same, `stop` signals nothing, keeps the PID file and says so, and `start` refuses (exit 1) until you delete the file. A `start` that fails, at the bind or loading the keys say, removes the PID file only if it still holds its own PID, and the Rust server removes its own on SIGTERM or Ctrl+C, as the Python one does. Any other signal that ends a process ends either server on the spot and leaves the file: SIGHUP when the terminal it runs in closes, SIGKILL, SIGQUIT, and on macOS SIGEMT. `status` then says stale and the next `start` replaces the file, as after a reboot. After the signal, requests in flight get 5 seconds to finish (Python's server allows 60), so a client stuck halfway through a request does not keep the server running; a second signal ends the wait at once. A PID that belongs to another user counts as a live process, not a stale one, and `stop` keeps the file either way; its exit code depends on what the system shows of that process. Where its command line or image can be read (Linux; Rust on Windows, through `tasklist`) and it is a server `stop` may not signal, `stop` exits 1. Where it cannot (macOS, which shows another user's command line only to root; Python on Windows when `OpenProcess` is refused), `stop` treats it as a program it cannot identify: it says Sentinel may still be running, signals nothing and exits 0. `stop` waits until the server has exited (up to 10 seconds) before it says "stopped"; if the server is still running then, `stop` says so, keeps the PID file and exits 1, and a second `stop` signals it once more, which ends either server's wait at once (both CLIs). Windows shows no command line to these checks, so there only the program counts: a process running `sentinel.exe` or a Python interpreter (`python.exe`, not `pythonw.exe`) is taken for the server, anything else is left alone. `stop` leaves a server started under `pythonw.exe` running and keeps its PID file, saying it does not look like Sentinel: end it in Task Manager and delete the file. Windows has no start-time check either, so after a reboot a Python program that got the PID would still be stopped.

`status`, `verify` and `audit` look only at `receipts.jsonl`, not at the per-session chains the pi extension writes ([receipts](docs/receipts.md#verifying)).

## HTTP API

All bodies are JSON. There is no authentication: any local process that can reach the port can call every route, including getting any receipt it likes signed and changing the state ([what receipts prove](docs/receipts.md#what-receipts-do-and-do-not-prove)).

| Route | Body | Does |
|---|---|---|
| `GET /health` | | `status`, `uptime`, `chain_length`, active `session` |
| `GET /state` | | `current`, `previous`, `entered_at`, `transition_count`, `description`, `allowed_tools`, `available_transitions` |
| `POST /gate` | `tool_name`, `tool_input` | `decision` (`allow`/`deny`), `reason`, `state`, `receipt_id`, `context`; runs tool-triggered transitions |
| `POST /receipt` | `tool_name`, `tool_input`, `tool_response` (or `tool_result`) | `receipt_id`, `chain_length`, `context` |
| `POST /transition` | `to_state`, optional `reason` | `previous`, `current`, `transition_count`; 400 for an unknown state |
| `POST /session` | `session_id` or `session_file`, anything else is kept as metadata | switches to that session's chain; `session`, `chain_length` |
| `POST /session/end` | optional `session_id` | switches back to `receipts.jsonl`; 409 if the id is not the active session |

Example `/gate` answer:

```json
{"decision": "deny", "reason": "Tool 'write' not allowed in state 'planning'. Allowed: ['read', 'bash', 'multi_tool_use\\\\.parallel']", "state": "planning", "receipt_id": "01a26dbb-cd1e-7bea-a262-91ad289ff0bf", "context": "[Sentinel] state=planning | receipt=01a26dbb-cd1e-7bea-a262-91ad289ff0bf | decision=deny"}
```

## Development and tests

Python:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
pytest
```

Rust:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

pi extension typecheck and tests (Node 22.19 or newer):

```bash
cd pi-extension
npm ci
npm run typecheck
npm test
```

Property tests (`tests/props_*.rs` with proptest, `tests/test_props_*.py` with hypothesis) feed the config loader, signing and the chain reader random, cut-off and damaged input. For a longer run: `PROPTEST_CASES=5000 cargo test --release --test props_config --test props_receipt` and `pytest --hypothesis-profile=fuzz tests/test_props_config.py tests/test_props_receipt.py` (2000 examples per property, a few minutes).

pytest treats every warning as an error (`filterwarnings` in `pyproject.toml`). It includes `tests/test_parity_live.py`, which runs both servers side by side. It uses `SENTINEL_RUST_BIN` if set, otherwise builds `target/debug/sentinel` with `cargo`, and is skipped when neither is available. CI (`.github/workflows/ci.yml`) runs the Rust checks on Ubuntu and macOS, pytest on Python 3.12 and 3.13 with the Rust binary built, and the extension typecheck and tests on Node 22 and 24.

## Design notes

- HTTP sidecar rather than prompt rules: the model cannot talk its way past it.
- JSONL rather than SQLite: append-only and readable with any tool.
- Ed25519 rather than HMAC: anyone with the public key can check a chain.
- UUIDv7 receipt ids sort by time.
- `state.json` is written to a temporary file and renamed into place.

## License

MIT
