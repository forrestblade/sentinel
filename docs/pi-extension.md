# The pi extension

`pi-extension/index.ts` connects [pi](https://pi.dev/) to a Sentinel server. It works with either server; it only speaks HTTP.

## Install

```bash
mkdir -p ~/.pi/agent/extensions/sentinel
cp pi-extension/index.ts ~/.pi/agent/extensions/sentinel/index.ts
```

Then start pi, or run `/reload` in a running session. To try it for one run without installing it, load the file directly:

```bash
pi -e ./pi-extension/index.ts
```

The extension imports only types from pi, so it needs no `npm install` to run. `npm ci` in `pi-extension/` is only for the typecheck and the tests.

## What it does

| pi event | Extension |
|---|---|
| `session_start` | If `/health` does not answer, starts `SENTINEL_COMMAND start` in the background and polls `/health` for up to 5 s. Then `POST /session` with the session file as `session_id`, so the session gets its own receipt chain. |
| `input`, `before_agent_start` | Guesses a state from the prompt text (table below). |
| `agent_start` | `POST /transition` to the guessed state. |
| `tool_call` | Guesses a state from the tool and its input, transitions to it, then `POST /gate`. A `deny` blocks the call and the reason goes back to the model as the tool result. |
| `tool_result` | `POST /receipt` with the input and the result (`content`, `details`, `isError`). |
| `agent_end` | `POST /transition` to `idle`. |
| `session_shutdown` | `POST /session/end` when pi quits or switches session (new, resume, fork). |

Every request fails open: if the server is down, answers with an error or with something that is not JSON, or does not answer within `SENTINEL_TIMEOUT_MS`, the tool runs and pi shows one warning, "Sentinel off; fail-open". If auto-start cannot run `SENTINEL_COMMAND` at all (not installed), or `start` exits before the server answers (the PID file names a program that may be a renamed server, the port is taken, no keys), the warning gives the reason, with `start`'s own error, and the extension stops waiting at once. That error is written to a new file with a random name in the temp directory (never one that already exists, so a planted link is not followed), removed once the start has succeeded or failed. A transition to a state the config does not define fails the same quiet way and the state stays where it was.

### State guesses

From the prompt, first match wins:

| Words in the prompt | State |
|---|---|
| push, publish, upload (with commit, branch, remote or origin), `git push` | `pushing` |
| commit, committing | `committing` |
| test, tests, pytest, `cargo test`, `npm test` | `testing` |
| review, audit, inspect, investigate, analyse, look into | `reviewing` |
| plan, design, approach, outline, "no code", "read-only", "don't edit" | `planning` |
| read, show, open, find, search, grep, list, status, diff, log | `reading` |
| write, edit, change, fix, add, remove, refactor, update, implement | `writing` |
| anything else | `thinking` |

From a tool call:

| Tool call | State |
|---|---|
| `bash` running tests (`npm test`, `pytest`, `cargo test`, `go test`, ...) | `testing` |
| `bash` starting with `git commit` | `committing` |
| `bash` starting with `git push` | `pushing` |
| `bash` starting with `ls`, `cat`, `find`, `rg`, `grep`, `git status`/`diff`/`log`/`show`/`branch`, ... | `reading` |
| any other `bash` | `writing` |
| `read`, `multi_tool_use.parallel` | `reading` |
| `edit`, `write` | `writing` |
| anything else | no transition |

These ten states are the ones in `sentinel.yaml.example` and in the config the Rust `sentinel init` writes. The Python `sentinel init` writes a five-state config (`idle`, `planning`, `developing`, `testing`, `reviewing`), where most of these transitions fail and the state stays put.

### What that means for gating

The extension transitions before it asks `/gate`, so with the ten-state config every built-in tool is allowed: a `write` during `planning` first moves the FSM to `writing`, which allows everything. Gating still applies to tools the extension does not recognise (custom and MCP tools) and to transitions that fail. With the Python five-state config, a `write` while in `planning` is denied, because `writing` does not exist there. Both runs are below; whether the extension should change state on its own at all is an [open question](open-questions.md).

## Commands

- `/sentinel-state`: state, receipt count, uptime, allowed tools and transitions
- `/sentinel-transition <state>`: move the FSM by hand
- `/sentinel-ui <on|off|toggle|verbose|compact|refresh>`: the optional widget below the editor; the status line entry (`🛡 <state> · <n>r`) is always on

## Environment variables

- `SENTINEL_URL`: server address, default `http://127.0.0.1:9800`
- `SENTINEL_COMMAND`: what auto-start runs, default `sentinel` from `PATH`. It is one program path, with no arguments, on every system (`uv run sentinel` does not work); a path with a space is fine. Set it to the Rust binary to auto-start that one.
- `SENTINEL_CONFIG`: passed as `--config <path>` before `start`. On Windows auto-start goes through `cmd.exe`; this and `SENTINEL_COMMAND` are quoted there when they hold a space or a character `cmd.exe` acts on, but `%NAME%` still expands, so keep `%` out of both ([details](python-and-rust.md#programs-they-run)).
- `SENTINEL_TIMEOUT_MS`: how long each request to the server may take before the extension gives up and fails open, default 3000

## Things to know

- Auto-start polls `/health` for up to 5 s. The Rust server answered within about 0.1 s on an M3 Pro and the Python server within about 1.3 s. Until 2026-12-12 the extension waited a fixed 0.8 s, which was too short for Python: the session began without its own chain and the first calls failed open.
- An auto-started server keeps running after pi exits, however pi ends: it runs in its own process group, so a signal that ends pi, SIGKILL or (macOS) SIGEMT included, which Node cannot catch, does not reach it. Stop it with `sentinel stop`. A pi ended during auto-start's wait leaves `start`'s error file in the temp directory.
- Python and Rust both install a command named `sentinel`. Whichever comes first on `PATH` is the one auto-start runs, unless `SENTINEL_COMMAND` says otherwise.

## Checked end to end

On 2026-12-12 both servers ran under pi 1.10 with this extension loaded through `-e`, a throwaway agent directory, and a stand-in model on localhost that answers with one tool call:

- Rust server auto-started, ten-state config, prompt "read the README", model calls `read`: session chain `transition → reading`, `gate_allow read`, `post_receipt read`, `transition → idle`, and the chain verified.
- Python server auto-started (after the polling change), five-state config, prompt "read the README", model calls `read`: session chain `gate_allow read`, `post_receipt read`, no transitions because `reading` is not a state there.
- Python server started beforehand, five-state config, prompt "plan the approach, no code yet", model calls `write`: `transition → planning`, `gate_deny write`, `transition → idle`; the file was not written and the model got the deny reason as the tool result.
- Rust server, ten-state config, same prompt and `write`: `transition → planning`, `transition → writing`, `gate_allow write`, `post_receipt write`; the file was written.

Not checked: the interactive TUI (status line, widget and the three commands), and Windows, where CI has a leg that has not run yet.

## Tests

```bash
cd pi-extension
npm ci
npm test            # node --test, straight from TypeScript (Node 22.19 or newer, the oldest pi supports)
npm run typecheck
```

`test/infer.test.ts` covers the two state-guess tables above, including the order rules are tried in. A few cases are pinned as they are, not as anyone wants them ([open questions](open-questions.md#9-state-guesses-that-are-probably-wrong)). `test/extension.test.ts`, `test/autostart.test.ts`, `test/startfail.test.ts` and `test/timeout.test.ts` load the extension into a fake pi with a fake `fetch` and check gating, the order of transition and gate, and every fail-open path: unreachable server, 500, non-JSON, failed transition, missing decision, dead server at receipt, agent start and end and shutdown, a `sentinel` command that does not exist, one whose `start` refuses, and a server that never answers.

Before 2026-12-13 those last two were not fail-open: a missing command crashed with an unhandled `spawn ... ENOENT`, and a hung server held every tool call forever.
