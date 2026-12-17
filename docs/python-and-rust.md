# Python and Rust

Sentinel has two implementations of the same server and CLI:

| | Python | Rust |
|---|---|---|
| Code | `sentinel/` | `src/` |
| HTTP | aiohttp | axum on tokio |
| Crypto | `cryptography` | `ed25519-dalek`, `sha2` |
| Install | `pip install -e .` | `cargo build --release` or `cargo install --path .` |
| `sentinel start` | foreground, or `--daemon` for background | foreground only |
| Config `sentinel init` writes | five states | ten states (same as `sentinel.yaml.example`) |
| Server ready after start (M3 Pro) | about 1.3 s | about 0.1 s |

Neither is marked as the main one yet; see [open questions](open-questions.md). The Python side came first and is what `pip install` and the pi extension's default `SENTINEL_COMMAND` run when it is first on `PATH`.

## What they share

- The HTTP routes, request bodies and response fields ([HTTP API](../README.md#http-api)).
- `sentinel.yaml` (default `~/.config/sentinel/sentinel.yaml`) and the data directory layout ([receipts](receipts.md#where-receipts-go)).
- The key files: PKCS#8 and SPKI PEM, private key written 0600.
- The subcommands and their options, except `start --daemon`.
- The receipt format, as long as the signed text (`tool_name`, `state`, `event` and the rest) holds only ASCII characters other than DEL (U+007F): every other ASCII character, control characters included, is written the same way by both (`tests/receipt.rs`, `tests/test_receipt.py`). Each `sentinel verify` accepts chains the other wrote, and each server can take over a data directory the other wrote: it reads `state.json` and appends to the same chain.

## Parity tests

`tests/parity/` holds fixtures both test suites read:

- `sentinel.yaml` and `scenarios.json`: seven request scenarios (gating, guarded auto-transitions, allowlist matching, `/receipt`, per-session logs, bad requests) with the expected responses and receipt chains. `tests/test_parity.py` runs them against the Python server and `tests/parity.rs` against the Rust server, both in-process.
- `chains/`: chains written by each server with one throwaway key (`tests/make_parity_chains.py` regenerates them; only the public key is kept). Each suite verifies both and checks that four edits (a changed tool name, a changed hash, a deleted receipt, two swapped receipts) are reported as a broken chain.
- `hashes.json`: the input hash each side stores for 16 inputs, including the ones where they differ.

`tests/test_parity_live.py` starts both servers as real processes, each set up by its own `sentinel init`, replays the scenarios over HTTP and runs both `sentinel verify` commands on every chain either server wrote, plus the tampered copies. It needs the Rust binary (`SENTINEL_RUST_BIN`, or `cargo` on `PATH` to build it) and is skipped without one.

## Programs they run

What `start`, `stop` and `status` need from the system, beyond the CLI itself:

- **Is the PID alive, and SIGTERM.** Rust runs the `kill` program (`kill -0`, `kill -TERM`) and calls kill(2) itself when it cannot run one: minimal Linux images such as Debian slim have no `kill`, which comes with procps. Python calls `os.kill`. Both count a process they may not signal (another user's, EPERM) as alive, and its command line decides; `kill -0` exits 1 for it as for no process, so when the program fails Rust asks kill(2) which it was. If SIGTERM fails and the process is still there, `stop` exits 1 and keeps the PID file. macOS lets only root read another user's command line, so there both `stop`s leave another user's server alone as an unreadable program and exit 0, PID file kept. A PID file that goes between a check and its read counts as no PID file.
- **The process's command line.** `/proc/<pid>/cmdline` on Linux and sysctl on macOS, in both. Elsewhere both run `ps -o args=`; without it the command line is unreadable, so `stop` and `start` touch nothing and say so.
- **The process's start time.** `/proc` on Linux, sysctl on macOS, no program. Elsewhere it is unknown and the stale check by start time is skipped.
- **Python's `start --daemon`** runs its own interpreter (`python -m sentinel.cli`), never `sentinel` from `PATH`.
- **The pi extension** runs `SENTINEL_COMMAND` (default `sentinel`) with `start`; through `cmd.exe` on Windows. If it cannot be run, pi warns with the reason and works on. On Windows the extension hands `cmd.exe` one line (separate arguments beside a shell draw DEP0190 on Node 24 and later), with `SENTINEL_COMMAND` and `SENTINEL_CONFIG` in double quotes when they hold a space or one of `& | < > ^ ( ) , ; =`, so `C:\Users\First Last\sentinel.yaml` works. Inside the quotes `cmd.exe` still expands `%NAME%`, so keep `%` out of both.

Windows, read from the code: Rust asks `tasklist` whether the PID is alive and Python asks `OpenProcess` and `GetExitCodeProcess` (a process that has exited but whose handle someone still holds is gone; when `OpenProcess` fails, only `ERROR_INVALID_PARAMETER` means no such process, and any other failure, such as access denied for another user's process, counts as alive, whose image then cannot be read, so `stop` leaves it alone and `start` refuses); both stop with `taskkill /PID <pid> /T /F`, which ends the whole process tree at once with no graceful shutdown. Neither reads the command line or the start time there; instead both read the image name (Rust from `tasklist /FO CSV`, Python with `QueryFullProcessImageNameW`) and take only `sentinel.exe` or a Python interpreter for the server (`python.exe`, `python3.13.exe`; not `pythonw.exe`, which also runs GUI programs, so a server started under it cannot be stopped with `stop`). Python's `start --daemon` starts the server with no console and in its own process group, since Windows ignores `start_new_session`. Rust runs `tasklist` once per check, so whether the PID is alive and its image come from the same answer; when `tasklist` cannot be run or fails, the PID counts as alive and unchecked ("could not be checked (tasklist failed), so it may be a Sentinel server"), so `stop` signals nothing and `start` refuses rather than taking a live server for stale. Without `taskkill`, both `stop`s exit 1 and keep the PID file while the server is still seen running.

CI runs both test suites on `windows-latest` (`.github/workflows/ci.yml`); until the first run there, none of this has run on Windows. What Windows skips, and why: in Rust every test marked `#[cfg(unix)]` (fake `kill` scripts, `/bin/sh` posing as a server, signals sent with kill(2)) and the start-time tests (`#[cfg(any(target_os = "macos", target_os = "linux"))]`); in Python the tests marked `posix_only` (they need `sleep` or `/bin/sh`, or a command line Windows does not read), `posix_kill` (EPERM from `os.kill(pid, 0)`, which Windows never asks), `start_time_known`, and the 0600 key-file check. What still runs there: `start`, `status` and `stop` of a real Rust server through `tasklist` and `taskkill`, the Python process check through the real kernel32, the Python `--daemon` round trip, invalid and stale PID files, the live parity tests with both servers, and everything that does not start a process. The pi extension's tests run on Windows with Node 24, auto-start through `cmd.exe` included; the planted-link test skips there.

## Where they differ

These differences are pinned by the tests above, so a change on either side shows up. None of them has been decided; they are listed in [open questions](open-questions.md).

- **Non-ASCII text and DEL in a receipt.** Python serialises the canonical form with `\uXXXX` escapes for every character outside ASCII and for DEL (U+007F); Rust writes those characters as raw UTF-8. A receipt whose `tool_name` or `state` contains such a character is signed over different bytes, so it verifies only with the implementation that wrote it (`tests/parity/chains/*-nonascii.jsonl`). The same rule changes `tool_input_hash` and `tool_output_hash` for inputs and outputs containing such characters; that does not break verification, but the same call gets a different hash from each server.
- **Numbers in tool inputs and outputs.** Python writes small exponents with two digits (`1.5e-07`) and Rust with one (`1.5e-7`), and integers above the u64 range stay exact in Python but become floats in Rust. Only the stored hashes differ (`tests/parity/hashes.json`).
- **Timestamps.** Python stores `time.time()` at full precision; Rust rounds to milliseconds. Both verify either.
- **Text, not format.** The deny reason lists the allowed patterns as a Python list in Python (`['read', 'bash']`) and as a Rust debug list in Rust (`["read", "bash"]`). A guard on a non-string input field compares against `str(value)` in Python (`True`, `None`) and against JSON in Rust (`true`, `null`). Patterns use Python's `re` in one and Rust's `regex` in the other: lookaround and backreferences load in Python and fail config loading in Rust. A set that Python warns about (`[[a]`, `[a&&b]`, `[a--b]`, `[a~~b]`, `[a||b]`) is refused by the Python loader, because Python warns (a FutureWarning) that the meaning of such a set will change in a later Python; `[a||b]` reads the same in both today (a, b or `|`), and is refused with the rest. Rust refuses `[[a]` itself and accepts the other four (`[a&&b]`, `[a--b]` and `[a~~b]` are set operators there; `[a--b]` was already an error in Python, as a bad range).
- **Unquoted numbers and booleans where the config expects text** (`host`, `data_dir`, `description`, `trigger`, a guard's `field` and `pattern`, entries of `allowed_tools`). Rust reads them as their text, so `trigger: 5` is the tool name `5` and `trigger: true` is `true`; Python refuses the config and names the field. Both refuse a list or mapping there, give a missing or null `description` the empty text and a missing or null `trigger` `manual`, and refuse a guard without a `field` (`tests/config.rs`, `tests/test_config.py`).
- **`sentinel init` writes a different example config**: five states in Python, ten (adding thinking, reading, writing, committing, pushing) in Rust. The pi extension expects the ten ([details](pi-extension.md#what-that-means-for-gating)).
