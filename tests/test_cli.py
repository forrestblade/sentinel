"""The Python CLI on bad input: the error on stderr and exit code 1, like the
Rust CLI, not a Python traceback."""

import pytest
from click.testing import CliRunner

from sentinel.cli import cli


def _run(*args: str):
    return CliRunner().invoke(cli, list(args))


@pytest.mark.parametrize("command", [["verify"], ["audit"], ["state"]])
def test_broken_config_is_a_message_and_exit_1(tmp_path, command):
    config = tmp_path / "sentinel.yaml"
    config.write_text("fsm: {")
    result = _run("--config", str(config), *command)
    assert result.exit_code == 1, result.output
    assert "not valid YAML" in result.output
    assert isinstance(result.exception, SystemExit)


@pytest.mark.parametrize("command", [["verify"], ["audit"]])
def test_cut_off_last_receipt_is_a_message_and_exit_1(tmp_path, command):
    data = tmp_path / "data"
    config = tmp_path / "sentinel.yaml"
    config.write_text(
        f"server: {{data_dir: '{data}'}}\nfsm: {{initial_state: a, states: {{a: {{}}}}}}\n"
    )
    assert _run("--config", str(config), "init", "--data-dir", str(data)).exit_code == 0
    (data / "receipts.jsonl").write_text('{"seq": 0, "tool')
    result = _run("--config", str(config), *command)
    assert result.exit_code == 1, result.output
    assert "Failed to parse receipt tail" in result.output
    assert isinstance(result.exception, SystemExit)
