# Open questions

Things the code does today that nobody has decided are right. Each one lists the options; none is chosen here.

## 1. Which implementation is the main one?

Python came first; the Rust port was merged later and now passes the same parity scenarios. Both install a command called `sentinel`.

- Keep both, with Python as the reference and Rust following it.
- Make Rust the main one (single binary, starts in about 0.1 s instead of 1.3 s, which matters for the pi extension's auto-start), and keep Python as a reference or drop it.
- Make Python the main one and drop or freeze the Rust port.

Whatever the choice, the README's quick start and the pi extension's default `SENTINEL_COMMAND` should point at it.

## 2. Non-ASCII text in signed fields

Python signs `\uXXXX` escapes, Rust raw UTF-8 ([details](python-and-rust.md#where-they-differ)). Today a receipt with a non-ASCII `tool_name` or `state` verifies only with the side that wrote it, and inputs with non-ASCII text get different hashes.

- Make Rust escape like Python (`ensure_ascii`). Existing Rust chains with non-ASCII text would stop verifying.
- Make Python write raw UTF-8 (`ensure_ascii=False`). Existing Python chains with non-ASCII text would stop verifying.
- Leave it, and keep it documented and pinned by tests.

A version field in the receipt, or a verifier that accepts both encodings, would let either change keep old chains valid.

## 3. Number formatting in hashed inputs

Exponents (`1.5e-07` against `1.5e-7`) and integers past u64 hash differently. This never breaks verification; it only matters if someone compares hashes across the two servers. Same options as question 2.

## 4. Should `sentinel verify` check per-session chains?

The pi extension writes every receipt to `sessions/*/receipts.jsonl`, but `sentinel verify` and `sentinel audit` read only `receipts.jsonl`, so for pi users they report an empty or old chain.

- Verify every chain under `data_dir` by default.
- Add an option to pick a session or a file.
- Leave it, and document the script in [receipts](receipts.md#verifying).

## 5. Should verifying need the private key?

`verify` and `audit` load `sentinel.key` but only use the public key. Requiring only `sentinel.pub` (or a `--public-key <file>` option) would let someone check a chain without being able to forge one.

## 6. Should the pi extension change state on its own?

The extension guesses a state from the prompt and from each tool call and transitions before asking `/gate`. With the ten-state config that means every built-in tool is allowed, because the FSM moves to a state that allows it first ([details](pi-extension.md#what-that-means-for-gating)). Gating then only bites for unrecognised tools.

- Keep it: Sentinel mainly records what happened, labelled by activity.
- Gate first, then transition, so a state like `planning` actually blocks `write`.
- Make the automatic transitions optional, or limit them to transitions the config lists.

## 7. Should listed transitions be enforced?

`/transition` accepts any defined state; the `transitions` list only drives tool-triggered transitions and what `/state` shows. Enforcing it would make `planning` a real lock but would break the pi extension's jumps between states unless the config lists them all (the ten-state config already uses `from: "*"` for every state).

## 8. One example config or two?

The Python `init` writes five states, the Rust `init` and `sentinel.yaml.example` ten, and the pi extension expects the ten. Picking one for both would remove a whole class of surprises.

## 9. Auto-start wait

The extension waits 0.8 s once after starting the server. That is long enough for Rust and too short for Python on an M3 Pro (about 1.3 s), so a session that auto-starts the Python server begins without a session chain. Polling `/health` for a few seconds would fix it for both.
