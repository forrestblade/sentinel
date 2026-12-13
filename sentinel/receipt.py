"""Cryptographic receipt chain with Ed25519 signing and SHA-256 hash linking."""

import json
import os
import time

if os.name == "posix":
    import fcntl
else:
    fcntl = None
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sentinel.crypto import sha256_hex, sign, verify
from sentinel.uuid7 import uuid7

GENESIS_SEED = "sentinel:genesis"


class ChainError(ValueError):
    """A chain file that cannot be opened for appending (its last line is not a receipt)."""


@dataclass(frozen=True)
class Receipt:
    id: str
    seq: int
    timestamp: float
    tool_name: str
    tool_input_hash: str
    tool_output_hash: str | None
    state: str
    prev_hash: str
    event: str
    signature: str

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "seq": self.seq,
            "timestamp": self.timestamp,
            "tool_name": self.tool_name,
            "tool_input_hash": self.tool_input_hash,
            "tool_output_hash": self.tool_output_hash,
            "state": self.state,
            "prev_hash": self.prev_hash,
            "event": self.event,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Receipt":
        return cls(**d)

    def canonical_bytes(self) -> bytes:
        """Canonical form for hashing/signing: sorted keys, no whitespace, no signature field."""
        d = self.to_dict()
        d.pop("signature")
        return json.dumps(d, sort_keys=True, separators=(",", ":")).encode("utf-8")


_STR = (str,)
_FIELD_TYPES: dict[str, tuple[type, ...]] = {
    "id": _STR,
    "seq": (int,),
    "timestamp": (int, float),
    "tool_name": _STR,
    "tool_input_hash": _STR,
    "tool_output_hash": (str, type(None)),
    "state": _STR,
    "prev_hash": _STR,
    "event": _STR,
    "signature": _STR,
}


class _Object(dict):
    """A JSON object that remembers which keys appeared more than once."""

    repeated: set[str]


def _object_with_repeats(pairs: list[tuple[str, object]]) -> _Object:
    obj = _Object()
    obj.repeated = set()
    for key, value in pairs:
        if key in obj:
            obj.repeated.add(key)
        obj[key] = value
    return obj


def parse_receipt(line: str) -> Receipt:
    """Parse one chain line into a Receipt.

    Raises ValueError (JSONDecodeError for bad JSON) for anything that is not a
    receipt: wrong JSON, a receipt field given twice, missing fields or fields
    of the wrong type. Unknown fields are ignored, repeated or not, as the Rust
    reader does.
    """
    try:
        data = json.loads(line, object_pairs_hook=_object_with_repeats)
    except RecursionError as e:
        raise ValueError("JSON nested too deeply") from e
    if not isinstance(data, dict):
        raise ValueError(f"expected a JSON object, got {type(data).__name__}")
    for name in _FIELD_TYPES:
        if name in data.repeated:
            # json.loads would keep the last value, so the first could say
            # anything and still verify.
            raise ValueError(f"duplicate field '{name}'")
    fields = {}
    for name, types in _FIELD_TYPES.items():
        if name not in data:
            raise ValueError(f"missing field '{name}'")
        value = data[name]
        if isinstance(value, bool) or not isinstance(value, types):
            kind = "dict" if isinstance(value, dict) else type(value).__name__
            raise ValueError(f"field '{name}' has the wrong type ({kind})")
        fields[name] = value
    return Receipt(**fields)


def _lines(path: Path) -> list[bytes]:
    """The file's lines as bytes, split on newline only, as the Rust reader
    does, so one damaged line does not make the rest unreadable."""
    return path.read_bytes().split(b"\n")


def _canonical_json(obj: object) -> bytes:
    """Canonical JSON encoding for hashing tool inputs/outputs."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


@dataclass(frozen=True)
class ChainCheck:
    """The result of checking a chain file."""

    valid: bool
    last_seq: int
    """The seq of the last receipt that verified, -1 if none did."""
    message: str
    checked: int
    """How many receipts verified before the end or the first failure.
    Counted line by line, so it does not depend on the seq values."""


class ReceiptChain:
    def __init__(
        self,
        chain_path: Path,
        private_key: Ed25519PrivateKey,
        public_key: Ed25519PublicKey,
    ) -> None:
        self._chain_path = chain_path
        self._private_key = private_key
        self._public_key = public_key
        self._seq = 0
        self._prev_hash = sha256_hex(GENESIS_SEED.encode("utf-8"))

        chain_path.parent.mkdir(parents=True, exist_ok=True)
        if chain_path.exists():
            self._load_tail()

    def _load_tail(self) -> None:
        """Load the last receipt to get seq and prev_hash."""
        for raw in reversed(_lines(self._chain_path)):
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            try:
                last = parse_receipt(raw.decode("utf-8"))
            except ValueError as e:
                raise ChainError(f"Failed to parse receipt tail: {e}") from e
            self._seq = last.seq + 1
            self._prev_hash = sha256_hex(last.canonical_bytes())
            return

    def append(
        self,
        tool_name: str,
        tool_input: object,
        tool_output: object | None,
        state: str,
        event: str,
    ) -> Receipt:
        """Create a signed receipt and append it to the chain."""
        input_hash = sha256_hex(_canonical_json(tool_input))
        output_hash = sha256_hex(_canonical_json(tool_output)) if tool_output is not None else None

        receipt = Receipt(
            id=str(uuid7()),
            seq=self._seq,
            timestamp=time.time(),
            tool_name=tool_name,
            tool_input_hash=input_hash,
            tool_output_hash=output_hash,
            state=state,
            prev_hash=self._prev_hash,
            event=event,
            signature="",  # placeholder, will be replaced
        )

        canonical = receipt.canonical_bytes()
        sig = sign(self._private_key, canonical)
        receipt = Receipt(**{**receipt.to_dict(), "signature": sig})

        line = json.dumps(receipt.to_dict(), separators=(",", ":")) + "\n"

        with open(self._chain_path, "a") as f:
            if fcntl is None:
                f.write(line)
            else:
                fcntl.flock(f, fcntl.LOCK_EX)
                try:
                    f.write(line)
                finally:
                    fcntl.flock(f, fcntl.LOCK_UN)

        self._prev_hash = sha256_hex(receipt.canonical_bytes())
        self._seq += 1

        return receipt

    def verify_chain(self) -> tuple[bool, int, str]:
        """Verify the entire receipt chain.

        Returns (valid, last_valid_seq, error_message).
        """
        check = self.check_chain()
        return check.valid, check.last_seq, check.message

    def check_chain(self) -> ChainCheck:
        """Verify the entire receipt chain and count the receipts checked."""
        if not self._chain_path.exists():
            return ChainCheck(True, -1, "Empty chain", 0)

        expected_prev = sha256_hex(GENESIS_SEED.encode("utf-8"))
        last_valid = -1
        checked = 0

        try:
            lines = _lines(self._chain_path)
        except OSError as e:
            return ChainCheck(False, -1, f"Failed to read chain: {e}", 0)

        for line_num, raw in enumerate(lines):
            try:
                line = raw.decode("utf-8").strip()
            except UnicodeDecodeError:
                return ChainCheck(False, last_valid, f"Line {line_num}: invalid UTF-8", checked)
            if not line:
                continue

            try:
                receipt = parse_receipt(line)
            except ValueError as e:
                return ChainCheck(False, last_valid, f"Line {line_num}: invalid JSON: {e}", checked)

            # Verify hash chain
            if receipt.prev_hash != expected_prev:
                return ChainCheck(False, last_valid, (
                    f"Seq {receipt.seq}: hash chain broken. "
                    f"Expected prev_hash={expected_prev[:16]}..., "
                    f"got {receipt.prev_hash[:16]}..."
                ), checked)

            # Verify signature
            canonical = receipt.canonical_bytes()
            if not verify(self._public_key, canonical, receipt.signature):
                return ChainCheck(False, last_valid, f"Seq {receipt.seq}: invalid signature", checked)

            expected_prev = sha256_hex(canonical)
            last_valid = receipt.seq
            checked += 1

        return ChainCheck(True, last_valid, "Chain valid", checked)

    def get_receipts(
        self,
        tool_name: str | None = None,
        state: str | None = None,
        event: str | None = None,
        limit: int | None = None,
    ) -> list[Receipt]:
        """Query receipts with optional filters. Returns most recent first."""
        if not self._chain_path.exists():
            return []

        all_receipts: list[Receipt] = []
        for raw in _lines(self._chain_path):
            # A line that is not a receipt (cut off by a crash, damaged, not
            # UTF-8) is skipped; the others are still listed.
            try:
                r = parse_receipt(raw.decode("utf-8"))
            except ValueError:
                continue
            if tool_name and r.tool_name != tool_name:
                continue
            if state and r.state != state:
                continue
            if event and r.event != event:
                continue
            all_receipts.append(r)

        all_receipts.reverse()
        if limit:
            all_receipts = all_receipts[:limit]
        return all_receipts

    @property
    def length(self) -> int:
        return self._seq
