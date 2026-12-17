# Receipts: how they are signed and verified

Every call to `/gate`, `/receipt` and `/transition` appends one signed receipt to a JSONL file. Both servers (Python and Rust) write the same format; the exceptions are listed in [Python and Rust](python-and-rust.md#where-they-differ).

## Where receipts go

Everything lives in `data_dir` from `sentinel.yaml` (default `~/.config/sentinel/data`):

```text
data_dir/
  keys/sentinel.key        Ed25519 private key, PKCS#8 PEM, mode 0600
  keys/sentinel.pub        Ed25519 public key, SPKI PEM
  state.json               current FSM state
  receipts.jsonl           the main chain (used while no session is active)
  sessions.jsonl           one line per session start and end
  current_session.json     the last session start or end
  sessions/<name>-<hash>/receipts.jsonl   one chain per session
  sentinel.pid             while the server runs
```

`POST /session` switches the server to the chain for that session (`<name>` is the file stem of `session_id`, `<hash>` the first 16 hex digits of its SHA-256), so a resumed session continues its own chain. `POST /session/end` switches back to `receipts.jsonl`. The pi extension calls both, so receipts from pi sessions land under `sessions/`, not in `receipts.jsonl`.

## A receipt

One JSON object per line. This one came from `POST /gate` with `{"tool_name": "read", "tool_input": {"path": "README.md"}}` on a fresh data directory:

```json
{
  "id": "01a26dbb-ca43-7618-afa2-4aee616c6d7f",
  "seq": 0,
  "timestamp": 1797137353.283571,
  "tool_name": "read",
  "tool_input_hash": "7d6441497d2a000b8143602a7817c90abe7db88e139f89c062a1c36cfe0ad9d6",
  "tool_output_hash": null,
  "state": "idle",
  "prev_hash": "64b07641fa675200384827cd65d9d7e5081e0fa73d2a6c002ecf2baa01b15970",
  "event": "gate_allow",
  "signature": "9OvMzlHmS81MbgMlE56TAmEhP3i3nleh6G5Own9ClCx0RIv2Geni+qX1P6CLz1cddKTyc3deKjaYXaj3IgqgCQ=="
}
```

| Field | Meaning |
|---|---|
| `id` | UUIDv7, so ids sort by time |
| `seq` | position in this chain, from 0 |
| `timestamp` | Unix seconds (Python keeps full precision, Rust milliseconds) |
| `tool_name` | the tool, or `manual_transition` for `/transition` |
| `tool_input_hash` | SHA-256 hex of the tool input as canonical JSON (below). For `/transition` the input is `{"from", "to", "reason"}` |
| `tool_output_hash` | same for the tool output; only `post_receipt` has one, otherwise `null` |
| `state` | FSM state when the receipt was written |
| `prev_hash` | SHA-256 hex of the previous receipt's canonical form; for `seq` 0 the SHA-256 of `sentinel:genesis` |
| `event` | `gate_allow`, `gate_deny`, `post_receipt` or `transition` |
| `signature` | base64 Ed25519 signature over the canonical form |

Only hashes are stored, never the inputs or outputs themselves.

## Canonical form

"Canonical JSON" is the value serialised with keys sorted and no whitespace (`separators=(",", ":")` in Python). For example, the input hash above and the genesis hash can be reproduced with:

```bash
printf '{"path":"README.md"}' | shasum -a 256
# 7d6441497d2a000b8143602a7817c90abe7db88e139f89c062a1c36cfe0ad9d6
printf 'sentinel:genesis' | shasum -a 256
# 64b07641fa675200384827cd65d9d7e5081e0fa73d2a6c002ecf2baa01b15970
```

A receipt's canonical form is the receipt without `signature`, serialised the same way and encoded as UTF-8. The server signs those bytes with the private key and hashes them for the next receipt's `prev_hash`.

## Verifying

```bash
sentinel verify
```

reads `data_dir/receipts.jsonl`, recomputes each canonical form, checks the signature with `keys/sentinel.pub` and the link to the previous receipt, and stops at the first failure:

```text
Chain valid: 3 receipts verified
CHAIN BROKEN at seq 2: Seq 2: invalid signature
```

It exits 1 when the chain is broken. A changed field breaks the signature; a deleted, inserted or reordered receipt breaks `prev_hash`. Receipts removed from the end of the file are not detected, because nothing records how long the chain was.

A damaged line (cut off by a crash mid-write, not UTF-8, not a receipt) is reported as a broken chain at that line; `sentinel audit` skips it and lists the rest. If the damaged line is the last one, both commands stop with `Failed to parse receipt tail: ...` and exit 1, because they open the chain for appending first, and neither server starts on that chain until the line is removed ([open question 13](open-questions.md#13-what-should-happen-to-a-receipt-cut-off-by-a-crash)). Unknown fields in a receipt line are ignored by both implementations, even when repeated. A receipt field given twice (`"tool_name":"x"` in front of the real one) is a damaged line in both: a JSON reader that keeps the last value would otherwise verify a line whose first value says anything. A signature must be the canonical base64 text.

A one-byte edit that leaves every signed value the same still verifies, because the signature covers the parsed values, not the line's bytes: an escape such as `\u00e9` written as `\u00E9`, or the 17th significant digit of a Python timestamp where both decimals round to the same number ([open question 12](open-questions.md#12-should-verify-check-the-lines-bytes)).

Two limits, the same in both implementations:

- `sentinel verify` checks only `receipts.jsonl`, not the per-session chains under `sessions/`, which is where the pi extension's receipts go.
- It loads the private key as well as the public key, so it cannot run where only the public key is.

Until that changes, this script verifies any one chain file with the public key alone. It needs the `cryptography` package: run it with the Python from your Sentinel install, which already has it, or `pip install cryptography` elsewhere.

```python
# verify_public.py PUBLIC_KEY_PEM CHAIN_JSONL
import base64, hashlib, json, sys
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key

FIELDS = ["id", "seq", "timestamp", "tool_name", "tool_input_hash",
          "tool_output_hash", "state", "prev_hash", "event"]

def receipt_fields(pairs):
    # Like sentinel verify: a receipt field given twice is refused,
    # any other field is ignored.
    seen = {}
    for key, value in pairs:
        if key in seen and key in FIELDS + ["signature"]:
            raise ValueError(f"duplicate field '{key}'")
        seen[key] = value
    return seen

public_key = load_pem_public_key(open(sys.argv[1], "rb").read())
prev_hash = hashlib.sha256(b"sentinel:genesis").hexdigest()
count = 0
for number, line in enumerate(open(sys.argv[2], encoding="utf-8")):
    if not line.strip():
        continue
    try:
        line_data = json.loads(line, object_pairs_hook=receipt_fields)
        receipt = {name: line_data[name] for name in FIELDS}
        signature_text = line_data["signature"]
    except (ValueError, KeyError, TypeError) as e:
        sys.exit(f"line {number}: not a receipt: {e}")
    signature = base64.b64decode(signature_text, validate=True)
    if base64.b64encode(signature).decode() != signature_text:
        sys.exit(f"seq {receipt['seq']}: signature is not canonical base64")
    canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
    if receipt["prev_hash"] != prev_hash:
        sys.exit(f"seq {receipt['seq']}: prev_hash does not match the previous receipt")
    try:
        public_key.verify(signature, canonical)
    except InvalidSignature:
        sys.exit(f"seq {receipt['seq']}: invalid signature")
    prev_hash = hashlib.sha256(canonical).hexdigest()
    count += 1
print(f"{count} receipts verified")
```

```bash
D=~/.config/sentinel/data
for f in "$D"/receipts.jsonl "$D"/sessions/*/receipts.jsonl; do
  [ -f "$f" ] || continue
  python verify_public.py "$D/keys/sentinel.pub" "$f"
done
```

Like `sentinel verify`, it reads only the ten receipt fields (the signature covers the other nine), ignores any other field and refuses a line that gives a receipt field twice (`tests/test_verify_public_script.py` checks that they agree). It follows Python's serialisation, so like `sentinel verify` in Python it rejects receipts the Rust server wrote with non-ASCII text or DEL in `tool_name` or `state` (see [Python and Rust](python-and-rust.md#where-they-differ)).

## What receipts do and do not prove

- They show that the server holding the private key signed this sequence of receipts, and that nobody without the key changed, removed, inserted or reordered receipts afterwards, except by cutting receipts off the end.
- They do not show that a receipt describes a real tool call. The HTTP API has no authentication: any process on the machine that can reach the port (any local user, any program you run, including the agent's own `bash` tool) can `POST /gate`, `/receipt` or `/transition` with any tool name, input and output, and the server signs the result like any other receipt. It can also switch the active state with `/transition` and the active chain with `/session` and `/session/end`. If `server.host` is set to something other than `127.0.0.1`, the same is true for anyone who can reach that address.
- Receipts do not name their session and a chain is not tied to one. A whole chain file under `sessions/` can be renamed or copied and passed off as another session's chain; it verifies just the same.
- So a valid chain is a record of what was sent to the server, signed by the server. It is evidence about the agent only as far as you trust every local process not to have talked to the server ([open question 14](open-questions.md#14-should-the-http-api-require-local-authentication)).
- The key sits next to the receipts, unencrypted. Anyone who can read `sentinel.key` can write a new valid chain. Copy `sentinel.pub` somewhere else if you want to check chains later against a key that cannot have been swapped.
- The pi extension fails open: while the server is down, tools run and no receipts are written. A gap in time between receipts is visible; the missing calls are not.
