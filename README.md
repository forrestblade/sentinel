# Sentinel

[![CI](https://github.com/forrestblade/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/forrestblade/sentinel/actions/workflows/ci.yml)

State-based tool gating and cryptographic receipt system for [pi](https://pi.dev/).

Sentinel keeps tool policy enforcement outside the model's prompt/context. It gates pi tool calls with deterministic Python code, then records tamper-evident receipts for the calls that run.

## Why Sentinel?

Prompt-only guardrails can be ignored, misread, or overridden by prompt injection. Sentinel enforces policy in a local service:

- **Deterministic allow/deny decisions** from a finite state machine (FSM)
- **Regex-based tool allowlists** per workflow state
- **Optional guarded transitions** based on tool inputs
- **Ed25519-signed receipts** for auditability
- **SHA-256 hash chaining** so receipt edits, deletions, and reordering are detectable
- **Fail-open behavior** if the server is unavailable, so coding sessions are not bricked

## How It Works

```text
pi tool call requested
    ↓
pi extension → POST http://127.0.0.1:9800/gate
    ↓
Sentinel checks current FSM state, allowed tools, and transition guards
    ↓ allow/deny
If allowed, the tool runs
    ↓
pi extension → POST http://127.0.0.1:9800/receipt
    ↓
Sentinel hashes input/output, links to previous receipt, signs, appends session JSONL
```

When pi starts, creates, forks, or resumes a session, the extension calls `/session`; Sentinel switches to a dedicated log under `data/sessions/`, so receipt sequence numbers start at `0` for a new session. Resuming the same pi session reopens the same log. When pi closes or switches away from a session, the extension calls `/session/end` to mark that receipt session ended.

Example receipt (one JSON object per line in `receipts.jsonl`):

```json
{
  "id": "01a26d68-622a-7aec-a471-89e9bfb1f824",
  "seq": 0,
  "timestamp": 1797131887.14623,
  "tool_name": "read",
  "tool_input_hash": "f2dbe1e618e68e3ffec6c4c0164076cb7328e5f2d0a8cf5b2882d5b06ee9a689",
  "tool_output_hash": null,
  "state": "idle",
  "prev_hash": "64b07641fa675200384827cd65d9d7e5081e0fa73d2a6c002ecf2baa01b15970",
  "event": "gate_allow",
  "signature": "z35F16vHBgZikFRTvyCWjXC5nZmxrv07su2825WEveDb0EDjSlTWXib2hOdxx4Jx4pmWTf3ab6fv4A6A8CLfBA=="
}
```

How a chain is built, in both implementations:

- `event` is `gate_allow` or `gate_deny` (from `/gate`, no output hash), `post_receipt` (from `/receipt`) or `transition` (from `/transition`, tool name `manual_transition`).
- `tool_input_hash` and `tool_output_hash` are the SHA-256 hex digest of the input and output serialised as JSON with sorted keys and no whitespace.
- The signed bytes ("canonical form") are the receipt without `signature`, serialised the same way. `signature` is the base64 Ed25519 signature over them.
- `prev_hash` is the SHA-256 hex digest of the previous receipt's canonical form. The first receipt's `prev_hash` is the SHA-256 of `sentinel:genesis`.
- `sentinel verify` re-derives the canonical form of every receipt, checks the signature and the link to the previous one, and stops at the first failure. Changing, deleting or reordering a receipt breaks the chain; removing receipts from the end does not.

## Installation

Requirements: Python 3.12+

```bash
git clone https://github.com/forrestblade/sentinel.git
cd sentinel
pip install -e .
sentinel init
sentinel start --daemon
sentinel status
```

For development, see [Development and tests](#development-and-tests).

## Configuration

Sentinel writes its default config to `~/.config/sentinel/sentinel.yaml` during `sentinel init`.

```yaml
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
      allowed_tools: ["read", "bash", "multi_tool_use\\.parallel"]

    developing:
      description: "Full tool access"
      allowed_tools: [".*"]

    testing:
      description: "Test execution only"
      allowed_tools: ["read", "bash", "multi_tool_use\\.parallel"]

    reviewing:
      description: "Read-only review"
      allowed_tools: ["read", "bash", "multi_tool_use\\.parallel"]

  transitions:
    - { from: idle, to: planning, trigger: manual }
    - { from: idle, to: developing, trigger: manual }
    - { from: planning, to: developing, trigger: manual }
    - from: developing
      to: testing
      trigger: bash
      guards:
        - field: command
          pattern: "^(pnpm|npm)\\s+test"
    - { from: testing, to: developing, trigger: manual }
    - { from: developing, to: reviewing, trigger: manual }
    - { from: reviewing, to: developing, trigger: manual }
    - { from: "*", to: idle, trigger: manual }
```

Tool names are matched as regular expressions. Guards match fields in the tool input and can trigger automatic state transitions.

## pi Integration

Sentinel runs as a pi extension. The extension:

- gates every pi tool call through `/gate`
- records every pi tool result through `/receipt`
- starts/resumes a separate receipt log for each pi session through `/session`
- auto-starts Sentinel on session start when possible
- auto-transitions FSM state from pi activity (`planning`, `developing`, `testing`, `idle`)
- shows a live status-line entry, with an optional widget
- adds commands for state, transitions, and widget controls

Install:

```bash
mkdir -p ~/.pi/agent/extensions/sentinel
cp pi-extension/index.ts ~/.pi/agent/extensions/sentinel/index.ts
```

Then start pi or run `/reload` inside an existing pi session.

Commands:

- `/sentinel-state` — show server, FSM, allowed tools, transitions, and receipt count
- `/sentinel-transition <state>` — manually transition FSM state
- `/sentinel-ui <on|off|toggle|verbose|compact|refresh>` — control the optional live widget

Optional environment variables:

- `SENTINEL_URL` — default `http://127.0.0.1:9800`
- `SENTINEL_COMMAND` — command used to auto-start Sentinel, default `sentinel`
- `SENTINEL_CONFIG` — config path passed as `sentinel --config <path> start`

pi tool names are lowercase (`read`, `bash`, `write`, `edit`). The default `planning` state allows read-only exploration with `read`, `bash`, and parallel read-only tool batches. The extension automatically moves to `developing` if `edit`, `write`, or a mutating shell command is requested.

## CLI

```text
sentinel --config <path> init       # Generate keys and config
sentinel start [--daemon]          # Start the HTTP server
sentinel stop                      # Stop the server
sentinel status                    # Show server, FSM state, chain length
sentinel state                     # Detailed FSM state and transitions
sentinel transition <state>        # Manually change state
sentinel verify                    # Verify receipt chain integrity
sentinel audit [-n 20]             # View receipt audit trail
sentinel audit --tool bash         # Filter by tool
sentinel audit --state developing  # Filter by state
sentinel audit --event gate_allow  # Filter by event
```

## Python and Rust

There are two implementations of the same server and CLI: Python (`sentinel/`, aiohttp, the one `pip install` and the pi extension start by default) and Rust (`src/`, axum and tokio, ed25519-dalek). They expose the same HTTP routes, read the same `sentinel.yaml` (default `~/.config/sentinel/sentinel.yaml`), use the same data directory layout and key files (PKCS#8 and SPKI PEM), and have the same subcommands, except that the Rust `start` runs in the foreground (no `--daemon`). Either one can take over a data directory the other wrote: it reads the FSM state, appends to the same receipt chain, and either `sentinel verify` checks a chain the other wrote.

Requirements for the Rust build: a Rust toolchain via [rustup](https://rustup.rs/). `rust-toolchain.toml` selects stable with rustfmt and clippy.

```bash
cargo build --release
./target/release/sentinel init
./target/release/sentinel start
```

Or install it as `sentinel` on your PATH with `cargo install --path .`. To have the pi extension auto-start the Rust binary instead of the Python one, point `SENTINEL_COMMAND` at it.

### Parity tests

`tests/parity/` holds fixtures both test suites read:

- `sentinel.yaml` and `scenarios.json`: seven request scenarios (gating, guarded auto-transitions, allowlist matching, `/receipt`, per-session logs, bad requests) with the expected responses and receipt chains. `tests/test_parity.py` runs them against the Python server and `tests/parity.rs` against the Rust server, both in-process.
- `chains/`: chains written by each server with one throwaway key (`tests/make_parity_chains.py` regenerates them; only the public key is kept). Each suite verifies both and checks that four edits (a changed tool name, a changed hash, a deleted receipt, two swapped receipts) are reported as a broken chain.
- `hashes.json`: the input hash each side stores for 16 inputs, including the ones where they differ.

`tests/test_parity_live.py` starts both servers as real processes, each set up by its own `sentinel init`, replays the scenarios over HTTP and runs both `sentinel verify` commands on every chain either server wrote, plus the tampered copies. It needs the Rust binary (`SENTINEL_RUST_BIN`, or `cargo` on PATH to build it) and is skipped without one.

### Where they differ

The receipt format is the same for ASCII text. These differences remain and are pinned by the tests above, so a change on either side shows up:

- **Non-ASCII text in a receipt.** Python serialises the canonical form with `\uXXXX` escapes for every character outside ASCII and for DEL (U+007F); Rust writes those characters as raw UTF-8. A receipt whose `tool_name` or `state` contains such a character is signed over different bytes, so it verifies only with the implementation that wrote it (`tests/parity/chains/*-nonascii.jsonl`). The same rule changes `tool_input_hash` and `tool_output_hash` for inputs and outputs containing such characters; that does not break verification, but the same call gets a different hash from each server.
- **Numbers in tool inputs and outputs.** Python writes small exponents with two digits (`1.5e-07`) and Rust with one (`1.5e-7`), and integers above the u64 range stay exact in Python but become floats in Rust. Only the stored hashes differ (`tests/parity/hashes.json`).
- **Timestamps.** Python stores `time.time()` at full precision; Rust rounds to milliseconds. Both verify either.
- **Text, not format.** The deny reason lists the allowed patterns as a Python list in Python (`['read', 'bash']`) and as a Rust debug list in Rust (`["read", "bash"]`). A guard on a non-string input field compares against `str(value)` in Python (`True`, `None`) and against JSON in Rust (`true`, `null`). Patterns use Python's `re` in one and Rust's `regex` in the other: lookaround and backreferences load in Python and fail config loading in Rust.
- **`sentinel init` writes a different example config**: five states in Python, ten (adding thinking, reading, writing, committing, pushing) in Rust.

Shared limitations: `sentinel verify` checks only `data_dir/receipts.jsonl`, not the per-session logs under `data_dir/sessions/` that the pi extension writes to, and it loads the private key although verifying needs only the public key.

## Development and tests

Python server (3.12 or newer):

```bash
pip install -e ".[dev]"
pytest
```

Rust port:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

pi extension typecheck (Node 22.19 or newer):

```bash
cd pi-extension
npm ci
npm run typecheck
```

`pytest` includes the cross-implementation tests in `tests/test_parity_live.py`, which use `SENTINEL_RUST_BIN` if set and otherwise build `target/debug/sentinel` with `cargo` (skipped when neither is there). See [Python and Rust](#python-and-rust).

CI (`.github/workflows/ci.yml`) runs all three: the Rust checks on Ubuntu and macOS, pytest on Python 3.12 and 3.13 with the Rust binary built for the parity tests, and the extension typecheck.

## HTTP API

- `GET /health` — server health, uptime, active session, receipt count
- `GET /state` — current FSM state, allowed tools, available transitions
- `POST /session` — start/resume a per-session receipt log; accepts `session_id` or `session_file`
- `POST /session/end` — end the active per-session receipt log
- `POST /gate` — gate a tool call
- `POST /receipt` — append a signed receipt for a tool result
- `POST /transition` — manually transition state

### `/gate` response

```json
{
  "decision": "allow",
  "reason": "Tool 'read' allowed in state 'planning'",
  "state": "planning",
  "receipt_id": "019d1238-481f-70fa-...",
  "context": "[Sentinel] state=planning | receipt=... | decision=allow"
}
```

## Failsafe Behavior

Sentinel is a safety overlay, not a hard runtime dependency. If the server is down, the pi extension allows tool calls to continue. Missing receipts or altered history are still detectable when verifying the chain.

## Design Notes

- **HTTP sidecar over prompt policy** — low latency and in-memory FSM state
- **JSONL over SQLite** — simple append-only receipt log
- **Ed25519 over HMAC** — externally verifiable signatures
- **UUIDv7 over UUIDv4** — chronological receipt IDs
- **Atomic state writes** — `os.replace()` prevents partial state files

## License

MIT
