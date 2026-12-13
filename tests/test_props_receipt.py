"""Property tests for signing and for receipt chains, including the chain
reader behind `sentinel verify` and `sentinel audit`. Text comes from all of
Unicode, not only ASCII."""

import json
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from sentinel.crypto import sign, verify
from sentinel.receipt import Receipt, ReceiptChain

# File and signature work makes single examples slow now and then; a deadline
# would turn that into flaky failures.
props = settings(deadline=None, suppress_health_check=[HealthCheck.too_slow])

PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
PUBLIC_KEY = PRIVATE_KEY.public_key()


@props
@given(st.binary(max_size=256))
def test_sign_then_verify(data):
    assert verify(PUBLIC_KEY, data, sign(PRIVATE_KEY, data))


@props
@given(st.binary(min_size=1, max_size=256), st.data())
def test_changed_data_fails_verify(data, draw):
    signature = sign(PRIVATE_KEY, data)
    i = draw.draw(st.integers(0, len(data) - 1))
    delta = draw.draw(st.integers(1, 255))
    changed = bytearray(data)
    changed[i] = (changed[i] + delta) % 256
    assert not verify(PUBLIC_KEY, bytes(changed), signature)


@props
@given(st.binary(max_size=64), st.data())
def test_changed_signature_fails_verify(data, draw):
    signature = sign(PRIVATE_KEY, data)
    i = draw.draw(st.integers(0, len(signature) - 1))
    replacement = draw.draw(st.characters(min_codepoint=0x20, max_codepoint=0x7E))
    assume(signature[i] != replacement)
    changed = signature[:i] + replacement + signature[i + 1:]
    assert not verify(PUBLIC_KEY, data, changed)


@props
@given(st.binary(max_size=64), st.text())
def test_verify_rejects_any_signature_text(data, text):
    assert not verify(PUBLIC_KEY, data, text)


json_values = st.recursive(
    st.one_of(st.none(), st.booleans(), st.integers(), st.floats(allow_nan=False), st.text()),
    lambda inner: st.one_of(
        st.lists(inner, max_size=3), st.dictionaries(st.text(), inner, max_size=3)
    ),
    max_leaves=12,
)
entries = st.tuples(
    st.text(),
    json_values,
    st.one_of(st.none(), json_values),
    st.text(),
    st.sampled_from(["gate_allow", "gate_deny", "post_receipt", "transition"]),
)


def write_chain(tmp: str, items) -> tuple[Path, list[Receipt]]:
    path = Path(tmp) / "receipts.jsonl"
    chain = ReceiptChain(path, PRIVATE_KEY, PUBLIC_KEY)
    return path, [chain.append(*item) for item in items]


def lenient_chain(path: Path) -> ReceiptChain:
    """A chain over `path` that has not read its tail, so a damaged file can
    be verified: the file is moved aside while the chain opens."""
    aside = path.with_suffix(".aside")
    path.rename(aside)
    chain = ReceiptChain(path, PRIVATE_KEY, PUBLIC_KEY)
    aside.rename(path)
    return chain


def parse_all(data: bytes) -> list[Receipt] | None:
    """The receipts in `data` exactly as parsed, or None if any line is not one."""
    try:
        lines = [line for line in data.decode("utf-8").split("\n") if line.strip()]
        return [Receipt.from_dict(json.loads(line)) for line in lines]
    except (UnicodeDecodeError, ValueError, TypeError):
        return None


@props
@given(st.lists(entries, min_size=1, max_size=5))
def test_appended_chain_verifies(items):
    with tempfile.TemporaryDirectory() as tmp:
        path, receipts = write_chain(tmp, items)
        chain = ReceiptChain(path, PRIVATE_KEY, PUBLIC_KEY)
        valid, last, message = chain.verify_chain()
        assert valid, message
        assert last == len(receipts) - 1
        assert chain.length == len(receipts)
        assert parse_all(path.read_bytes()) == receipts
        assert list(reversed(chain.get_receipts())) == receipts


@props
@given(st.lists(entries, min_size=1, max_size=3), st.lists(entries, min_size=1, max_size=3))
def test_reopened_chain_keeps_verifying(first, second):
    with tempfile.TemporaryDirectory() as tmp:
        path, _ = write_chain(tmp, first)
        chain = ReceiptChain(path, PRIVATE_KEY, PUBLIC_KEY)
        for item in second:
            chain.append(*item)
        valid, last, message = ReceiptChain(path, PRIVATE_KEY, PUBLIC_KEY).verify_chain()
        assert valid, message
        assert last == len(first) + len(second) - 1


@props
@given(
    st.lists(entries, min_size=1, max_size=3),
    st.integers(0, 2**32),
    st.integers(0, 2**32),
    st.integers(0, 255),
)
def test_one_byte_change_fails_verify(items, line_pick, byte_pick, replacement):
    """Any one-byte change inside a receipt line fails verify, unless it
    leaves every receipt exactly as signed (`\\u00e9` as `\\u00E9`)."""
    with tempfile.TemporaryDirectory() as tmp:
        path, receipts = write_chain(tmp, items)
        lines = path.read_bytes().split(b"\n")[:-1]
        # Line lengths vary with the timestamp, so pick positions by modulo
        # rather than drawing them from the data.
        n = line_pick % len(lines)
        i = byte_pick % len(lines[n])
        assume(lines[n][i] != replacement)
        line = bytearray(lines[n])
        line[i] = replacement
        lines[n] = bytes(line)
        changed = b"\n".join(lines) + b"\n"
        path.write_bytes(changed)

        valid, _, _ = lenient_chain(path).verify_chain()
        if valid:
            assert parse_all(changed) == receipts, "a changed receipt verified"


@props
@given(st.lists(entries, min_size=1, max_size=3), st.integers(0, 2**32))
def test_truncated_chain_is_reported(items, cut_pick):
    """Cutting the file anywhere (a crash mid-write) breaks the chain unless
    the cut falls on a line boundary; audit still lists the complete lines."""
    with tempfile.TemporaryDirectory() as tmp:
        path, receipts = write_chain(tmp, items)
        data = path.read_bytes()
        cut = cut_pick % (len(data) + 1)
        prefix = data[:cut]
        path.write_bytes(prefix)

        at_boundary = cut == 0 or prefix.endswith(b"\n") or data[cut:cut + 1] == b"\n"
        chain = lenient_chain(path)
        valid, _, message = chain.verify_chain()
        assert valid == at_boundary, message
        complete = len([line for line in prefix.split(b"\n") if parse_all(line) not in (None, [])])
        assert len(chain.get_receipts()) == complete


receipt_keys = [
    "id", "seq", "timestamp", "tool_name", "tool_input_hash", "tool_output_hash",
    "state", "prev_hash", "event", "signature",
]
field_values = st.one_of(
    st.none(), st.booleans(), st.integers(), st.floats(allow_nan=False), st.text(),
    st.text(alphabet="0123456789abcdefé", max_size=40), st.lists(st.integers(), max_size=2),
)
receipt_shaped = st.dictionaries(
    st.one_of(st.sampled_from(receipt_keys), st.text(max_size=5)), field_values, max_size=12
).map(lambda d: json.dumps(d))
forged = st.fixed_dictionaries({key: field_values for key in receipt_keys}).map(json.dumps)
garbage_lines = st.one_of(
    forged,
    receipt_shaped,
    st.text().map(lambda t: t.replace("\n", " ").replace("\r", " ")),
    json_values.map(json.dumps),
    st.binary(max_size=40).map(lambda b: b.replace(b"\n", b" ").decode("latin-1")),
)


@props
@given(
    st.lists(entries, max_size=3),
    st.lists(st.tuples(st.integers(0, 100), garbage_lines), min_size=1, max_size=3),
    st.booleans(),
)
def test_garbled_lines_never_crash(items, garbage, raw_bytes):
    """Garbage anywhere in the file: verify and audit return results, and
    reopening the chain either works or raises ValueError, never anything else."""
    with tempfile.TemporaryDirectory() as tmp:
        path, _ = write_chain(tmp, items)
        lines = path.read_bytes().split(b"\n")[:-1] if path.exists() else []
        for at, line in garbage:
            # Latin-1 bytes are often not UTF-8, like a damaged file.
            encoded = line.encode("latin-1", "replace") if raw_bytes else line.encode("utf-8")
            lines.insert(at % (len(lines) + 1), encoded)
        path.write_bytes(b"\n".join(lines) + b"\n")

        try:
            ReceiptChain(path, PRIVATE_KEY, PUBLIC_KEY)
        except ValueError:
            pass
        chain = lenient_chain(path)
        valid, last, message = chain.verify_chain()
        assert message
        assert last >= -1 or not valid
        assert len(chain.get_receipts(limit=5)) <= 5
