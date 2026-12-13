"""Tests for the cryptographic receipt chain."""

import json

import pytest

from sentinel.receipt import Receipt, ReceiptChain


def test_append_creates_receipt(key_pair, data_dir):
    priv, pub, _ = key_pair
    chain = ReceiptChain(data_dir / "receipts.jsonl", priv, pub)
    receipt = chain.append("read", {"file_path": "/test"}, {"content": "hello"}, "idle", "gate_allow")
    assert receipt.tool_name == "read"
    assert receipt.seq == 0
    assert receipt.event == "gate_allow"
    assert receipt.signature != ""


def test_chain_links_receipts(key_pair, data_dir):
    priv, pub, _ = key_pair
    chain = ReceiptChain(data_dir / "receipts.jsonl", priv, pub)
    r1 = chain.append("read", {"path": "a"}, None, "idle", "gate_allow")
    r2 = chain.append("write", {"path": "b"}, {"ok": True}, "developing", "gate_allow")
    assert r2.seq == 1
    assert r2.prev_hash != r1.prev_hash  # prev_hash of r2 = hash of r1's canonical form


def test_verify_valid_chain(key_pair, data_dir):
    priv, pub, _ = key_pair
    chain = ReceiptChain(data_dir / "receipts.jsonl", priv, pub)
    chain.append("read", {"a": 1}, None, "idle", "gate_allow")
    chain.append("write", {"b": 2}, {"ok": True}, "idle", "post_receipt")
    chain.append("bash", {"cmd": "ls"}, {"out": "file"}, "developing", "gate_allow")

    valid, last_seq, msg = chain.verify_chain()
    assert valid
    assert last_seq == 2
    assert "valid" in msg.lower()


def test_verify_detects_tampered_field(key_pair, data_dir):
    priv, pub, _ = key_pair
    chain_path = data_dir / "receipts.jsonl"
    chain = ReceiptChain(chain_path, priv, pub)
    chain.append("read", {"a": 1}, None, "idle", "gate_allow")
    chain.append("write", {"b": 2}, None, "idle", "gate_allow")

    # Tamper with the first receipt's tool_name
    lines = chain_path.read_text().splitlines()
    data = json.loads(lines[0])
    data["tool_name"] = "TAMPERED"
    lines[0] = json.dumps(data, separators=(",", ":"))
    chain_path.write_text("\n".join(lines) + "\n")

    chain2 = ReceiptChain(chain_path, priv, pub)
    valid, last_seq, msg = chain2.verify_chain()
    assert not valid
    assert "signature" in msg.lower() or "hash" in msg.lower()


def test_verify_detects_deleted_entry(key_pair, data_dir):
    priv, pub, _ = key_pair
    chain_path = data_dir / "receipts.jsonl"
    chain = ReceiptChain(chain_path, priv, pub)
    chain.append("read", {"a": 1}, None, "idle", "gate_allow")
    chain.append("write", {"b": 2}, None, "idle", "gate_allow")
    chain.append("bash", {"c": 3}, None, "idle", "gate_allow")

    # Delete the middle entry
    lines = chain_path.read_text().splitlines()
    chain_path.write_text(lines[0] + "\n" + lines[2] + "\n")

    chain2 = ReceiptChain(chain_path, priv, pub)
    valid, _, msg = chain2.verify_chain()
    assert not valid
    assert "hash chain broken" in msg.lower()


def test_verify_empty_chain(key_pair, data_dir):
    priv, pub, _ = key_pair
    chain = ReceiptChain(data_dir / "receipts.jsonl", priv, pub)
    valid, last_seq, _ = chain.verify_chain()
    assert valid
    assert last_seq == -1


def test_chain_reloads_from_disk(key_pair, data_dir):
    priv, pub, _ = key_pair
    chain_path = data_dir / "receipts.jsonl"

    chain1 = ReceiptChain(chain_path, priv, pub)
    chain1.append("read", {"a": 1}, None, "idle", "gate_allow")
    chain1.append("write", {"b": 2}, None, "idle", "gate_allow")

    # Create new chain instance from same file
    chain2 = ReceiptChain(chain_path, priv, pub)
    assert chain2.length == 2
    r3 = chain2.append("bash", {"c": 3}, None, "idle", "gate_allow")
    assert r3.seq == 2

    # Verify the whole chain still works
    valid, last_seq, _ = chain2.verify_chain()
    assert valid
    assert last_seq == 2


def test_query_by_tool_name(key_pair, data_dir):
    priv, pub, _ = key_pair
    chain = ReceiptChain(data_dir / "receipts.jsonl", priv, pub)
    chain.append("read", {"a": 1}, None, "idle", "gate_allow")
    chain.append("write", {"b": 2}, None, "idle", "gate_allow")
    chain.append("read", {"c": 3}, None, "idle", "gate_allow")

    results = chain.get_receipts(tool_name="read")
    assert len(results) == 2
    assert all(r.tool_name == "read" for r in results)


def test_query_by_state(key_pair, data_dir):
    priv, pub, _ = key_pair
    chain = ReceiptChain(data_dir / "receipts.jsonl", priv, pub)
    chain.append("read", {"a": 1}, None, "idle", "gate_allow")
    chain.append("write", {"b": 2}, None, "developing", "gate_allow")

    results = chain.get_receipts(state="developing")
    assert len(results) == 1
    assert results[0].tool_name == "write"


def test_query_with_limit(key_pair, data_dir):
    priv, pub, _ = key_pair
    chain = ReceiptChain(data_dir / "receipts.jsonl", priv, pub)
    for i in range(10):
        chain.append("read", {"i": i}, None, "idle", "gate_allow")

    results = chain.get_receipts(limit=3)
    assert len(results) == 3
    # Most recent first
    assert results[0].seq == 9


def test_receipt_canonical_bytes_excludes_signature():
    receipt = Receipt(
        id="test-id", seq=0, timestamp=1000.0, tool_name="read",
        tool_input_hash="abc", tool_output_hash=None, state="idle",
        prev_hash="def", event="gate_allow", signature="should-be-excluded",
    )
    canonical = receipt.canonical_bytes()
    assert b"signature" not in canonical
    assert b"should-be-excluded" not in canonical


def test_receipt_canonical_bytes_deterministic():
    receipt = Receipt(
        id="test-id", seq=0, timestamp=1000.0, tool_name="read",
        tool_input_hash="abc", tool_output_hash=None, state="idle",
        prev_hash="def", event="gate_allow", signature="sig",
    )
    assert receipt.canonical_bytes() == receipt.canonical_bytes()


def test_output_hash_none_for_gate_events(key_pair, data_dir):
    priv, pub, _ = key_pair
    chain = ReceiptChain(data_dir / "receipts.jsonl", priv, pub)
    receipt = chain.append("read", {"path": "/test"}, None, "idle", "gate_allow")
    assert receipt.tool_output_hash is None


# Lines a crash, a disk error or a hand edit can leave in a chain. Each of
# these used to raise from verify_chain or get_receipts (JSONDecodeError,
# UnicodeDecodeError, TypeError, KeyError, RecursionError) instead of being
# reported or skipped.
BAD_LINES = [
    b'{"seq": 0, "tool_na',                       # cut off mid-write
    b"\x80\x81",                                  # not UTF-8
    b"null",
    b"[1, 2]",
    b"{}",
    b'{"id": "x"}',                                # fields missing
    b"[" * 100_000 + b"]" * 100_000,              # nested past the recursion limit
]


def _receipt_with(**fields) -> bytes:
    base = {
        "id": "x", "seq": 0, "timestamp": 0.0, "tool_name": "read",
        "tool_input_hash": "", "tool_output_hash": None, "state": "idle",
        "prev_hash": "", "event": "gate_allow", "signature": "",
    }
    return json.dumps({**base, **fields}).encode()


BAD_LINES += [
    _receipt_with(prev_hash=None),                  # prev_hash[:16] on None
    _receipt_with(seq="0"),
    _receipt_with(extra="field"),                  # unknown fields are ignored, as in Rust
]


@pytest.mark.parametrize("bad", BAD_LINES, ids=range(len(BAD_LINES)))
@pytest.mark.parametrize("position", ["first", "middle", "last"])
def test_bad_line_is_reported_not_raised(key_pair, data_dir, bad, position):
    priv, pub, _ = key_pair
    path = data_dir / "receipts.jsonl"
    chain = ReceiptChain(path, priv, pub)
    chain.append("read", {"a": 1}, None, "idle", "gate_allow")
    chain.append("write", {"b": 2}, None, "idle", "gate_allow")
    lines = path.read_bytes().split(b"\n")[:-1]
    at = {"first": 0, "middle": 1, "last": len(lines)}[position]
    lines.insert(at, bad)
    path.write_bytes(b"\n".join(lines) + b"\n")

    valid, last_seq, msg = chain.verify_chain()
    assert not valid
    assert last_seq == at - 1
    assert msg.startswith((f"Line {at}:", "Seq "))
    good = [r.tool_name for r in chain.get_receipts()]
    assert "read" in good and "write" in good

    if position != "last":
        assert ReceiptChain(path, priv, pub).length == 2
    elif b"extra" in bad:
        assert ReceiptChain(path, priv, pub).length == 1  # its own seq 0, plus one
    else:
        with pytest.raises(ValueError, match="receipt tail"):
            ReceiptChain(path, priv, pub)


def _chain_with_first_line(key_pair, data_dir, edit):
    priv, pub, _ = key_pair
    path = data_dir / "receipts.jsonl"
    chain = ReceiptChain(path, priv, pub)
    chain.append("read", {"a": 1}, None, "idle", "gate_allow")
    chain.append("write", {"b": 2}, None, "idle", "gate_allow")
    lines = path.read_text().splitlines()
    lines[0] = edit(lines[0])
    path.write_text("\n".join(lines) + "\n")
    return chain


@pytest.mark.parametrize("field", ["tool_name", "seq", "signature"])
def test_duplicate_field_is_rejected(key_pair, data_dir, field):
    """A planted duplicate of a receipt field must not verify (json.loads keeps
    the last value, so the first could say anything); Rust rejects it too."""
    planted = json.dumps({field: "rm_rf_everything"})[1:-1]
    chain = _chain_with_first_line(key_pair, data_dir, lambda line: "{" + planted + "," + line[1:])
    valid, last_seq, msg = chain.verify_chain()
    assert not valid
    assert last_seq == -1
    assert msg == f"Line 0: invalid JSON: duplicate field '{field}'"
    assert [r.seq for r in chain.get_receipts()] == [1]


def test_duplicate_unknown_field_is_ignored(key_pair, data_dir):
    """Unknown fields are ignored, repeated or not, as the Rust reader does."""
    chain = _chain_with_first_line(key_pair, data_dir, lambda line: '{"x":1,"x":{"y":1,"y":2},' + line[1:])
    assert chain.verify_chain() == (True, 1, "Chain valid")


def _signed_lines(private_key, seqs: list[int]) -> str:
    """Signed receipts with the given seq values, linked as the server links
    them. The seq field is signed but not checked against the line's position."""
    from sentinel.crypto import sha256_hex, sign

    prev_hash = sha256_hex(b"sentinel:genesis")
    lines = []
    for index, seq in enumerate(seqs):
        receipt = Receipt(
            id=f"id-{index}", seq=seq, timestamp=1.5, tool_name="read",
            tool_input_hash="00", tool_output_hash=None, state="idle",
            prev_hash=prev_hash, event="gate_allow", signature="",
        )
        receipt = Receipt(**{**receipt.to_dict(), "signature": sign(private_key, receipt.canonical_bytes())})
        prev_hash = sha256_hex(receipt.canonical_bytes())
        lines.append(json.dumps(receipt.to_dict(), separators=(",", ":")) + "\n")
    return "".join(lines)


def test_check_chain_counts_lines_not_seq_values(key_pair, data_dir):
    priv, pub, _ = key_pair
    path = data_dir / "receipts.jsonl"
    path.write_text(_signed_lines(priv, [7, 7, 100]))
    chain = ReceiptChain(path, priv, pub)

    check = chain.check_chain()
    assert check.valid, check.message
    assert check.checked == 3
    assert check.last_seq == 100
    assert chain.length == 101


def test_check_chain_counts_only_receipts_before_the_break(key_pair, data_dir):
    priv, pub, _ = key_pair
    path = data_dir / "receipts.jsonl"
    chain = ReceiptChain(path, priv, pub)
    for tool in ("read", "write", "bash"):
        chain.append(tool, {}, None, "idle", "gate_allow")
    path.write_text("\n" + path.read_text().replace('"write"', '"rm"', 1))

    check = chain.check_chain()
    assert not check.valid
    assert check.checked == 1
    assert check.last_seq == 0


def test_check_chain_on_a_missing_or_blank_file_checks_nothing(key_pair, data_dir):
    priv, pub, _ = key_pair
    path = data_dir / "receipts.jsonl"
    chain = ReceiptChain(path, priv, pub)
    assert chain.check_chain().checked == 0
    path.write_text("\n\n")
    check = chain.check_chain()
    assert check.valid
    assert check.checked == 0


def _rust_ascii_escape(c: str) -> str:
    """JSON text for one ASCII character the way serde_json writes it."""
    short = {'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f"}
    if c in short:
        return short[c]
    if ord(c) < 0x20:
        return f"\\u{ord(c):04x}"
    return c


def test_canonical_json_agrees_with_rust_for_ascii_except_del():
    """Python escapes DEL, Rust writes it raw; every other ASCII character is
    written alike (docs/python-and-rust.md; tests/receipt.rs pins the Rust side)."""
    for code in range(0x80):
        c = chr(code)
        python = json.dumps(c, separators=(",", ":"))
        rust = f'"{_rust_ascii_escape(c)}"'
        if c == "\x7f":
            assert python == '"\\u007f"'
            assert python != rust
        else:
            assert python == rust, hex(code)
