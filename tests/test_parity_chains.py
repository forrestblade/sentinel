"""Verify the committed chains in tests/parity/chains/ with the Python verifier.

python.jsonl was written by the Python server and rust.jsonl by the Rust server,
with the same key and the same requests (tests/make_parity_chains.py). Both must
verify, and any edit to one receipt must break them. tests/parity.rs runs the
same checks with the Rust verifier.

The *-nonascii.jsonl chains pin a known format difference (see "Python and Rust"
in the README): each verifies only with the implementation that wrote it.
"""

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel.crypto import load_public_key
from sentinel.receipt import ReceiptChain
from tests.parity_support import PARITY_DIR, TAMPER_KINDS, chain_lines, tamper

CHAINS = PARITY_DIR / "chains"

# Chain file -> does the Python verifier accept it?
EXPECTED = {
    "python.jsonl": True,
    "rust.jsonl": True,
    "python-nonascii.jsonl": True,
    "rust-nonascii.jsonl": False,
}


def verify(path):
    # Verification only needs the public key; the private key is never used.
    chain = ReceiptChain(path, Ed25519PrivateKey.generate(), load_public_key(CHAINS / "sentinel.pub"))
    return chain.verify_chain()


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_committed_chain(name):
    valid, last_seq, message = verify(CHAINS / name)
    assert valid is EXPECTED[name], message
    if valid:
        assert last_seq == len(chain_lines(CHAINS / name)) - 1
    else:
        assert message == "Seq 0: invalid signature"


@pytest.mark.parametrize("kind", TAMPER_KINDS)
@pytest.mark.parametrize("name", ["python.jsonl", "rust.jsonl"])
def test_tampered_chain_is_broken(tmp_path, name, kind):
    path = tmp_path / name
    path.write_text("\n".join(tamper(chain_lines(CHAINS / name), kind)) + "\n")
    valid, last_seq, message = verify(path)
    assert not valid
    assert last_seq == 0, message
    assert message.startswith("Seq "), message


HASH_CASES = json.loads((PARITY_DIR / "hashes.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", HASH_CASES, ids=[c["input"] for c in HASH_CASES])
def test_input_hash(tmp_path, case):
    """The Python server hashes tool inputs to the values in tests/parity/hashes.json."""
    private_key = Ed25519PrivateKey.generate()
    chain = ReceiptChain(tmp_path / "r.jsonl", private_key, private_key.public_key())
    receipt = chain.append("t", json.loads(case["input"]), json.loads(case["input"]), "idle", "e")
    assert receipt.tool_input_hash == case["python"]
    assert receipt.tool_output_hash == case["python"]
    assert (case["python"] == case["rust"]) == ("why" not in case)
