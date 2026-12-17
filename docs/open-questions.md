# Open questions

Things the code does today that nobody has decided are right. Each one lists the options; none is chosen here.

## 1. Which implementation is the main one?

Python came first; the Rust port was merged later and now passes the same parity scenarios. Both install a command called `sentinel`.

- Keep both, with Python as the reference and Rust following it.
- Make Rust the main one (single binary, starts in about 0.1 s instead of 1.3 s), and keep Python as a reference or drop it.
- Make Python the main one and drop or freeze the Rust port.

Whatever the choice, the README's quick start and the pi extension's default `SENTINEL_COMMAND` should point at it.

## 2. Non-ASCII text in signed fields

For every character outside ASCII and for DEL (U+007F), the one ASCII character where they differ, Python signs `\uXXXX` escapes and Rust raw UTF-8 ([details](python-and-rust.md#where-they-differ)). Today a receipt whose `tool_name` or `state` holds such a character verifies only with the side that wrote it, and inputs with such characters get different hashes.

- Make Rust escape like Python (`ensure_ascii`). Existing Rust chains with non-ASCII text or DEL would stop verifying.
- Make Python write raw UTF-8 (`ensure_ascii=False`). Existing Python chains with non-ASCII text or DEL would stop verifying.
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

## 9. State guesses that are probably wrong

The pi extension's guesses are plain regexes ([tables](pi-extension.md#state-guesses)); the tests pin these as they are:

- Negation is ignored: "don't push, just commit" guesses `pushing`.
- "read" anywhere outranks every write verb: "read the spec and implement it" guesses `reading`.
- `git commit` and `git push` count only at the start of a bash command, so `cd repo && git commit` guesses `writing`.
- A read-only first word hides the rest: `echo x > f`, `find . -delete` and `git branch -D old` guess `reading`.

With the ten-state config this changes only the label on receipts ([question 6](#6-should-the-pi-extension-change-state-on-its-own)). If transitions ever gate for real, these would let writes through under a read-only label. Options: tighten the regexes (parse `&&`, `;`, `|` and redirects), or drop bash-based guesses and leave bash in the state the prompt set.

## 10. How long should the extension wait for the server?

Each request now gives up after `SENTINEL_TIMEOUT_MS`, 3000 ms by default, and the tool runs ungated. A local server answers in milliseconds, so 3 s only matters when something is wrong; a shorter default fails open sooner, a longer one tolerates a slow disk.

## 11. `init --data-dir` does not write the data dir into a new config

Both CLIs write the example config with `data_dir: "~/.config/sentinel/data"` and put the keys under `--data-dir`. With a new config and a different `--data-dir`, `start` then looks for keys in the default place and fails (and the Python server creates the empty default directory before failing). Writing the given `--data-dir` into a newly created config would fix it; the parity tests work around it by writing their own config first.

## 12. Should verify check the line's bytes?

The signature covers the receipt's values, so a few one-byte edits to a line verify: the hex digits of a `\uXXXX` escape in another case (`\u00e9` as `\u00E9`), and the last digit of a 17-digit Python timestamp when both decimals parse to the same float. No signed value changes; the property tests allow exactly these. Only the line differs.

- Leave it: what is signed cannot change.
- Also require each line to equal its own serialisation byte for byte. Each side would then need the other's exact serialisation to keep verifying the other's chains (today they differ only where [question 2](#2-non-ascii-text-in-signed-fields) already breaks verification).

## 13. What should happen to a receipt cut off by a crash?

If the server dies in the middle of writing a receipt, the last line of the chain is incomplete. Both servers then refuse to start on that chain (`Failed to parse receipt tail`), `verify` and `audit` stop with the same message, and the pi extension carries on without receipts because it fails open.

- Leave it: someone has to look at the file and remove the line by hand.
- Skip a cut-off last line when opening the chain, append after it, and let `verify` report it.
- Move the cut-off line aside to a separate file on start and say so in the log.

## 14. Should the HTTP API require local authentication?

Every route is open to any process that can reach the port, so any local program can get a receipt of its choosing signed, move to any defined state (so to one that allows more tools) or switch the active chain. The pi extension is the only intended caller.

- Leave it, and keep the limit documented ([what receipts prove](receipts.md#what-receipts-do-and-do-not-prove)).
- A token written next to the keys (mode 0600) at start, read by the extension and required on every request except `/health`. Stops other users, not programs running as the same user.
- A Unix socket with file permissions instead of TCP. Same limit, and Windows would need another transport.
- Record the session id in each receipt, so a chain at least cannot be passed off as another session's. Changes the signed format (see question 2 on versioning).

## 15. What range and order may `seq` have?

`seq` is signed, but neither verifier checks it against the receipt's position: a chain whose receipts carry seq 7, 7 and 100, correctly linked and signed, verifies. `sentinel verify` counts the receipts it checked, so it says 3; its `CHAIN BROKEN at seq N` line still prints the last good seq plus one, which is the failing line's position only in a chain numbered from 0 without gaps. The range differs too: Python accepts any integer, so it verifies and appends after a receipt with seq 2^63, while Rust reads seq as a signed 64-bit number and refuses that chain (`Failed to parse receipt tail`). Both accept negative seqs.

- Leave it: only a holder of the private key can write such a chain.
- Require seq 0, 1, 2, ... in order in both verifiers, and report the line number, not seq, when it breaks.
- Limit seq to 0 through 2^63 - 1 in Python, as Rust has it.

## 16. What if two writers append to one chain?

Each server reads the chain's last receipt once, when it opens the chain, and links every later receipt to what it wrote itself. Two writers on one file (two servers on the same data dir, or a CLI and a server) therefore both link to the same receipt, and from the second one on `verify` reports the chain broken. Python takes a file lock for each write, which keeps lines whole but does not re-read the tail; Rust takes no lock. Both `sentinel start` commands refuse while `sentinel.pid` names a live Sentinel server, one whose command line is `sentinel ... start` or Python running it (Rust since 2026-12-13). Since 2026-12-15 both also refuse while it names a live process of another program, since a renamed server looks the same (since 2026-12-16 not when that process started after the file was written), and a start on its way out removes the PID file only while it holds its own PID (before 2026-12-13, a second Rust server wrote its PID over the file and, when the port was taken, deleted the running server's PID file on its way out). That stops a second server started with `sentinel start` on the same data dir, Python or Rust; the other cases above remain.

- Leave it, and say in the docs that one data dir has one server.
- Lock the chain file for the whole append and re-read the tail under the lock, in both.
