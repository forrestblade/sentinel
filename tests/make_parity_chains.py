"""Regenerate the receipt chains in tests/parity/chains/.

    python tests/make_parity_chains.py

Starts the Python server and the Rust server (built with cargo) on free ports
with one throwaway Ed25519 key, sends both the same requests, and copies the
chains they write. Only the public key is kept; the private key stays in a temp
dir and is deleted, so nobody can extend the committed chains.
"""

import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tests.parity_support import (  # noqa: E402
    PARITY_DIR,
    find_rust_cli,
    free_port,
    http,
    python_cli,
    run_cli,
    running_server,
    write_config,
)

CHAINS_DIR = PARITY_DIR / "chains"

ASCII_STEPS = [
    ("POST", "/gate", {"tool_name": "read", "tool_input": {"file_path": "/src/app.py"}}),
    ("POST", "/transition", {"to_state": "planning", "reason": "golden"}),
    ("POST", "/gate", {"tool_name": "edit", "tool_input": {"path": "README.md"}}),
    ("POST", "/receipt", {
        "tool_name": "read",
        "tool_input": {"file_path": "/src/app.py"},
        "tool_response": {"content": "ok", "exit_code": 0},
    }),
    ("POST", "/transition", {"to_state": "idle"}),
]

# A tool name outside ASCII: the two implementations sign different bytes for it.
NON_ASCII_STEPS = [
    ("POST", "/gate", {"tool_name": "lire_\u00e9", "tool_input": {"chemin": "caf\u00e9"}}),
    ("POST", "/gate", {"tool_name": "read", "tool_input": {}}),
    ("POST", "/gate", {"tool_name": "read", "tool_input": {}}),
]


def write_chain(cli: list[str], key_dir: Path, steps, out: Path) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        port = free_port()
        config_path, data_dir = write_config(tmp_path, port)
        shutil.copytree(key_dir, data_dir / "keys")
        with running_server(cli, config_path, port):
            for method, path, body in steps:
                status, reply = http(port, method, path, body)
                assert status == 200, (path, status, reply)
        shutil.copyfile(data_dir / "receipts.jsonl", out)


def main() -> None:
    rust = find_rust_cli()
    if rust is None:
        sys.exit("cargo not found; set SENTINEL_RUST_BIN or install Rust")
    CHAINS_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        config_path, data_dir = write_config(tmp_path)
        result = run_cli(python_cli(), config_path, "init", "--data-dir", str(data_dir))
        assert result.returncode == 0, result.stderr
        key_dir = data_dir / "keys"
        shutil.copyfile(key_dir / "sentinel.pub", CHAINS_DIR / "sentinel.pub")
        for name, cli in (("python", python_cli()), ("rust", rust)):
            write_chain(cli, key_dir, ASCII_STEPS, CHAINS_DIR / f"{name}.jsonl")
            write_chain(cli, key_dir, NON_ASCII_STEPS, CHAINS_DIR / f"{name}-nonascii.jsonl")
    print(f"wrote {sorted(p.name for p in CHAINS_DIR.iterdir())}")


if __name__ == "__main__":
    main()
