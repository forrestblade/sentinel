"""Tests for configuration loading and validation."""

import sys

import pytest
import yaml

from sentinel.config import ConfigError, load_config


def test_valid_config_loads(sample_config):
    assert sample_config.fsm.initial_state == "idle"
    assert "idle" in sample_config.fsm.states
    assert "planning" in sample_config.fsm.states
    assert len(sample_config.fsm.transitions) == 6


def test_state_has_allowed_tools(sample_config):
    planning = sample_config.fsm.states["planning"]
    assert "read" in planning.allowed_tools
    assert "bash" in planning.allowed_tools


def test_transition_with_guards(sample_config):
    guarded = [t for t in sample_config.fsm.transitions if t.guards]
    assert len(guarded) == 1
    assert guarded[0].from_state == "developing"
    assert guarded[0].to_state == "testing"
    assert guarded[0].guards[0].field == "command"


def test_server_defaults(tmp_path):
    config_file = tmp_path / "minimal.yaml"
    config_file.write_text(yaml.dump({
        "fsm": {
            "initial_state": "start",
            "states": {"start": {"description": "begin", "allowed_tools": [".*"]}},
        }
    }))
    cfg = load_config(config_file)
    assert cfg.server.host == "127.0.0.1"
    assert cfg.server.port == 9800


def test_missing_fsm_section(tmp_path):
    config_file = tmp_path / "bad.yaml"
    config_file.write_text(yaml.dump({"server": {}}))
    with pytest.raises(ConfigError, match="fsm"):
        load_config(config_file)


def test_missing_initial_state(tmp_path):
    config_file = tmp_path / "bad.yaml"
    config_file.write_text(yaml.dump({
        "fsm": {
            "states": {"a": {"description": "x", "allowed_tools": []}},
        }
    }))
    with pytest.raises(ConfigError, match="initial_state"):
        load_config(config_file)


def test_initial_state_not_defined(tmp_path):
    config_file = tmp_path / "bad.yaml"
    config_file.write_text(yaml.dump({
        "fsm": {
            "initial_state": "nonexistent",
            "states": {"a": {"description": "x", "allowed_tools": []}},
        }
    }))
    with pytest.raises(ConfigError, match="nonexistent"):
        load_config(config_file)


def test_transition_from_unknown_state(tmp_path):
    config_file = tmp_path / "bad.yaml"
    config_file.write_text(yaml.dump({
        "fsm": {
            "initial_state": "a",
            "states": {"a": {"description": "x", "allowed_tools": []}},
            "transitions": [{"from": "unknown", "to": "a", "trigger": "manual"}],
        }
    }))
    with pytest.raises(ConfigError, match="unknown"):
        load_config(config_file)


def test_transition_to_unknown_state(tmp_path):
    config_file = tmp_path / "bad.yaml"
    config_file.write_text(yaml.dump({
        "fsm": {
            "initial_state": "a",
            "states": {"a": {"description": "x", "allowed_tools": []}},
            "transitions": [{"from": "a", "to": "nowhere", "trigger": "manual"}],
        }
    }))
    with pytest.raises(ConfigError, match="nowhere"):
        load_config(config_file)


def test_wildcard_from_state_allowed(tmp_path):
    config_file = tmp_path / "ok.yaml"
    config_file.write_text(yaml.dump({
        "fsm": {
            "initial_state": "a",
            "states": {"a": {"description": "x", "allowed_tools": []}},
            "transitions": [{"from": "*", "to": "a", "trigger": "manual"}],
        }
    }))
    cfg = load_config(config_file)
    assert cfg.fsm.transitions[0].from_state == "*"


def test_invalid_regex_in_allowed_tools(tmp_path):
    config_file = tmp_path / "bad.yaml"
    config_file.write_text(yaml.dump({
        "fsm": {
            "initial_state": "a",
            "states": {"a": {"description": "x", "allowed_tools": ["[invalid"]}},
        }
    }))
    with pytest.raises(ConfigError, match="regex"):
        load_config(config_file)


@pytest.mark.parametrize("pattern", ["[[a]", "[a&&b]", "[a~~b]", "[a||b]"])
def test_regex_that_python_warns_about_is_refused(tmp_path, pattern):
    """re.compile takes `[[a]` with a FutureWarning ("Possible nested set");
    the Rust CLI refuses it, so this one does too. Python also warns about
    the other three (the meaning of such a set will change in a later
    Python), so they are refused as well; `[a||b]` reads the same in both
    today. The warning must not escape as an error either (pytest runs with
    filterwarnings = error)."""
    config_file = tmp_path / "bad.yaml"
    config_file.write_text(yaml.dump({
        "fsm": {
            "initial_state": "a",
            "states": {"a": {"description": "x", "allowed_tools": [pattern]}},
        }
    }))
    with pytest.raises(ConfigError, match="regex"):
        load_config(config_file)


def test_invalid_regex_in_guard(tmp_path):
    config_file = tmp_path / "bad.yaml"
    config_file.write_text(yaml.dump({
        "fsm": {
            "initial_state": "a",
            "states": {
                "a": {"description": "x", "allowed_tools": []},
                "b": {"description": "y", "allowed_tools": []},
            },
            "transitions": [{
                "from": "a", "to": "b", "trigger": "bash",
                "guards": [{"field": "cmd", "pattern": "[bad"}],
            }],
        }
    }))
    with pytest.raises(ConfigError, match="regex"):
        load_config(config_file)


# Each of these used to escape load_config as a YAMLError, UnicodeDecodeError,
# AttributeError or TypeError instead of a ConfigError.
@pytest.mark.parametrize("text", [
    b"\x80",                                             # not UTF-8
    b"\x00",                                             # YAML refuses NUL
    b"fsm: {",                                           # not YAML
    b"server: [1]\nfsm: {initial_state: a, states: {a: {}}}",
    b"server: {data_dir: 5}\nfsm: {initial_state: a, states: {a: {}}}",
    b"fsm: [a]",
    b"fsm: {initial_state: a, states: [a]}",
    b"fsm: {initial_state: a, states: {a: null}}",
    b"fsm: {initial_state: a, states: {a: {allowed_tools: 5}}}",
    b"fsm: {initial_state: a, states: {a: {allowed_tools: [5]}}}",
    b"fsm: {initial_state: [a], states: {a: {}}}",
    b"fsm: {initial_state: a, states: {a: {}}, transitions: [a]}",
    b"fsm: {initial_state: a, states: {a: {}}, transitions: [{from: [a], to: a}]}",
    b"fsm: {initial_state: a, states: {a: {}}, transitions: [{from: a, to: a, guards: [x]}]}",
    b"fsm: {initial_state: a, states: {a: {}}, transitions: [{from: a, to: a, guards: [{field: f, pattern: 5}]}]}",
    # description, trigger and guard field must be strings; Rust refuses
    # lists and mappings there too (tests/config.rs)
    b"fsm: {initial_state: a, states: {a: {description: [x]}}}",
    b"fsm: {initial_state: a, states: {a: {description: {x: 1}}}}",
    b"fsm: {initial_state: a, states: {a: {description: 5}}}",
    b"fsm: {initial_state: a, states: {a: {}}, transitions: [{from: a, to: a, trigger: [bash]}]}",
    b"fsm: {initial_state: a, states: {a: {}}, transitions: [{from: a, to: a, trigger: true}]}",
    b"fsm: {initial_state: a, states: {a: {}}, transitions: [{from: a, to: a, guards: [{field: [f], pattern: x}]}]}",
    b"fsm: {initial_state: a, states: {a: {}}, transitions: [{from: a, to: a, guards: [{field: 5, pattern: x}]}]}",
    b"fsm: {initial_state: a, states: {a: {}}, transitions: [{from: a, to: a, guards: [{field: null, pattern: x}]}]}",
    # expanduser raises RuntimeError for ~name when there is no such user.
    # Not on Windows: there ntpath.expanduser guesses the home folder's
    # sibling named name and does not check that the user exists.
    pytest.param(
        b"server: {data_dir: ~no-such-user-sentinel/data}\nfsm: {initial_state: a, states: {a: {}}}",
        marks=pytest.mark.skipif(sys.platform == "win32", reason="Windows expanduser does not check ~name"),
    ),
])
def test_malformed_config_raises_config_error(tmp_path, text):
    config_file = tmp_path / "sentinel.yaml"
    config_file.write_bytes(text)
    with pytest.raises(ConfigError) as info:
        load_config(config_file)
    assert str(info.value)


def test_missing_config_raises_config_error(tmp_path):
    with pytest.raises(ConfigError, match="Failed to read config"):
        load_config(tmp_path / "missing.yaml")


def test_null_description_and_trigger_take_the_defaults(tmp_path):
    """As in Rust: a null description is empty and a null trigger is manual."""
    config_file = tmp_path / "sentinel.yaml"
    config_file.write_text(
        "fsm: {initial_state: a, states: {a: {description: null}},"
        " transitions: [{from: a, to: a, trigger: ~}]}"
    )
    config = load_config(config_file)
    assert config.fsm.states["a"].description == ""
    assert config.fsm.transitions[0].trigger == "manual"


@pytest.mark.parametrize("what,where", [
    ("description", "fsm: {initial_state: a, states: {a: {description: 5}}}"),
    ("trigger", "fsm: {initial_state: a, states: {a: {}}, transitions: [{from: a, to: a, trigger: 5}]}"),
    ("field", "fsm: {initial_state: a, states: {a: {}}, transitions: [{from: a, to: a, guards: [{field: 5, pattern: x}]}]}"),
])
def test_non_string_text_field_names_the_field(tmp_path, what, where):
    config_file = tmp_path / "sentinel.yaml"
    config_file.write_text(where)
    with pytest.raises(ConfigError, match="must be a string, got 5") as info:
        load_config(config_file)
    assert what in str(info.value)
