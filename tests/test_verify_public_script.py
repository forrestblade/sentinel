"""The public-key script in docs/receipts.md must agree with `sentinel verify`
(ReceiptChain.verify_chain) on what verifies."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from sentinel.receipt import ReceiptChain

DOC = Path(__file__).resolve().parent.parent / "docs" / "receipts.md"


def _script(tmp_path: Path) -> Path:
    blocks = re.findall(r"```python\n(.*?)```", DOC.read_text(), re.S)
    [source] = [b for b in blocks if b.startswith("# verify_public.py")]
    path = tmp_path / "verify_public.py"
    path.write_text(source)
    return path


def _first_line_edits():
    return {
        "unchanged": lambda line: line,
        "unknown field": lambda line: '{"note":"x",' + line[1:],
        "repeated unknown field": lambda line: '{"x":1,"x":2,' + line[1:],
        "repeated receipt field": lambda line: '{"tool_name":"rm_rf_everything",' + line[1:],
        "changed value": lambda line: line.replace('"tool_name":"read"', '"tool_name":"rm"'),
    }


@pytest.mark.parametrize("edit", sorted(_first_line_edits()))
def test_script_agrees_with_verify(tmp_path, key_pair, data_dir, edit):
    priv, pub, key_dir = key_pair
    path = data_dir / "receipts.jsonl"
    chain = ReceiptChain(path, priv, pub)
    chain.append("read", {"a": 1}, None, "idle", "gate_allow")
    chain.append("write", {"b": 2}, None, "idle", "gate_allow")
    lines = path.read_text().splitlines()
    lines[0] = _first_line_edits()[edit](lines[0])
    path.write_text("\n".join(lines) + "\n")

    valid, _, message = chain.verify_chain()
    result = subprocess.run(
        [sys.executable, str(_script(tmp_path)), str(key_dir / "sentinel.pub"), str(path)],
        capture_output=True, text=True,
    )
    assert (result.returncode == 0) is valid, (message, result.stdout, result.stderr)
    if valid:
        assert result.stdout == "2 receipts verified\n"
    assert "Traceback" not in result.stderr


CHAINS = Path(__file__).resolve().parent / "parity" / "chains"


@pytest.mark.parametrize("name", ["python.jsonl", "rust.jsonl", "python-nonascii.jsonl", "rust-nonascii.jsonl"])
def test_script_agrees_on_committed_chains(tmp_path, name):
    from tests.test_parity_chains import EXPECTED

    result = subprocess.run(
        [sys.executable, str(_script(tmp_path)), str(CHAINS / "sentinel.pub"), str(CHAINS / name)],
        capture_output=True, text=True,
    )
    assert (result.returncode == 0) is EXPECTED[name], result.stderr
