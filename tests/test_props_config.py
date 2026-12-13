"""Property tests for the config loader: whatever the file holds, load_config
returns a consistent config or raises ConfigError, never anything else."""

import re
import tempfile
from pathlib import Path

import yaml
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from sentinel.config import ConfigError, load_config

# File work makes single examples slow now and then; a deadline would turn
# that into flaky failures.
props = settings(deadline=None, suppress_health_check=[HealthCheck.too_slow])

SAMPLE = """\
server:
  host: "127.0.0.1"
  port: 9800
  data_dir: "~/.config/sentinel/data"
fsm:
  initial_state: "idle"
  states:
    idle:
      description: "No active workflow"
      allowed_tools: [".*"]
    planning:
      allowed_tools: ["read", "bash", "multi_tool_use\\\\.parallel"]
  transitions:
    - { from: idle, to: planning, trigger: manual }
    - from: "*"
      to: idle
    - from: planning
      to: idle
      trigger: bash
      guards:
        - { field: command, pattern: "^(pnpm|npm)\\\\s+test" }
"""

KEYS = [
    "server", "host", "port", "data_dir", "fsm", "initial_state", "states", "idle",
    "planning", "description", "allowed_tools", "transitions", "from", "to", "trigger",
    "guards", "field", "pattern",
]



def check_config(data: bytes) -> None:
    """Loads `data` as a config file: it must load and be consistent, or raise
    ConfigError with a message. Any other exception fails the test."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sentinel.yaml"
        path.write_bytes(data)
        try:
            config = load_config(path)
        except ConfigError as error:
            assert str(error).strip()
            return
    fsm = config.fsm
    assert isinstance(fsm.initial_state, str) and fsm.initial_state
    assert fsm.initial_state in fsm.states
    for name, state in fsm.states.items():
        assert state.name == name
        assert isinstance(state.description, str)
        for pattern in state.allowed_tools:
            re.compile(pattern)
    for transition in fsm.transitions:
        assert transition.from_state == "*" or transition.from_state in fsm.states
        assert transition.to_state in fsm.states
        assert isinstance(transition.trigger, str)
        for guard in transition.guards:
            assert isinstance(guard.field, str)
            re.compile(guard.pattern)


leaves = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(),
    st.floats(allow_nan=False),
    st.sampled_from(KEYS),
    st.sampled_from(["*", ".*", "(", "[", "a{2,1}", "\\", "(?=x)", "é", ""]),
    st.text(),
)
config_trees = st.recursive(
    leaves,
    lambda inner: st.one_of(
        st.lists(inner, max_size=4),
        st.dictionaries(st.sampled_from(KEYS), inner, max_size=5),
    ),
    max_leaves=40,
)


@props
@given(st.binary(max_size=512))
def test_config_arbitrary_bytes(data):
    check_config(data)


@props
@given(st.text())
def test_config_arbitrary_text(text):
    check_config(text.encode("utf-8"))


@props
@given(st.integers(min_value=0, max_value=len(SAMPLE)))
def test_config_truncated_sample(cut):
    check_config(SAMPLE.encode("utf-8")[:cut])


@props
@given(
    st.integers(min_value=0, max_value=len(SAMPLE)),
    st.integers(min_value=0, max_value=8),
    st.text(alphabet=" \n\t:{}[]\"'#&*!|>-abcdefgh0123456789", max_size=8),
)
def test_config_edited_sample(position, delete, insert):
    data = SAMPLE.encode("utf-8")
    check_config(data[:position] + insert.encode("utf-8") + data[position + delete:])


@props
@given(config_trees, st.booleans())
def test_config_shaped_trees(tree, wrap):
    if wrap:
        tree = {"fsm": tree}
    check_config(yaml.safe_dump(tree, allow_unicode=True).encode("utf-8"))


@props
@given(
    st.lists(st.text(alphabet="abcdefghé_", min_size=1, max_size=8), min_size=1, max_size=5, unique=True),
    st.lists(st.sampled_from([".*", "read", "bash|write", "multi_tool_use\\.parallel"]), max_size=3),
    st.lists(st.tuples(st.integers(0, 100), st.integers(0, 100)), max_size=5),
    st.integers(min_value=0, max_value=65535),
)
def test_valid_configs_load_as_written(names, patterns, edges, port):
    doc = {
        "server": {"port": port, "data_dir": "/tmp/sentinel-data"},
        "fsm": {
            "initial_state": names[0],
            "states": {name: {"allowed_tools": patterns} for name in names},
            "transitions": [
                {"from": names[a % len(names)], "to": names[b % len(names)]} for a, b in edges
            ],
        },
    }
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sentinel.yaml"
        path.write_text(yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")
        config = load_config(path)
    assert config.server.port == port
    assert set(config.fsm.states) == set(names)
    assert len(config.fsm.transitions) == len(edges)
    assert all(t.trigger == "manual" for t in config.fsm.transitions)
