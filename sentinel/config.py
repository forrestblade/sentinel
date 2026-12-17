"""Configuration loading and validation."""

import re
import warnings
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass(frozen=True)
class GuardCondition:
    field: str
    pattern: str

    def __post_init__(self) -> None:
        re.compile(self.pattern)


@dataclass(frozen=True)
class Transition:
    from_state: str
    to_state: str
    trigger: str
    guards: list[GuardCondition] = field(default_factory=list)


@dataclass(frozen=True)
class StateConfig:
    name: str
    description: str
    allowed_tools: list[str]

    def __post_init__(self) -> None:
        for pattern in self.allowed_tools:
            re.compile(pattern)


@dataclass(frozen=True)
class FSMConfig:
    initial_state: str
    states: dict[str, StateConfig]
    transitions: list[Transition]


@dataclass(frozen=True)
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 9800
    data_dir: Path = field(default_factory=lambda: Path.home() / ".config" / "sentinel" / "data")


@dataclass(frozen=True)
class SentinelConfig:
    fsm: FSMConfig
    server: ServerConfig


class ConfigError(Exception):
    pass


def _mapping(value: object, what: str) -> dict:
    """`value` as a mapping; a missing or null section counts as empty."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{what} must be a mapping")
    return value


def _sequence(value: object, what: str) -> list:
    """`value` as a list; missing or null counts as empty."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"{what} must be a list")
    return value


def _name(value: object, what: str) -> object:
    """A state name: any scalar YAML gives, as before, but not a list or mapping."""
    if isinstance(value, (list, dict)):
        raise ConfigError(f"{what} must be a state name, not a {type(value).__name__}")
    return value


def _text(value: object, default: str, what: str) -> str:
    """A text field: missing or null gives `default`, as in Rust. Anything
    other than a string is refused; Rust reads an unquoted number or boolean
    as its text, Python asks for quotes (docs/python-and-rust.md)."""
    if value is None:
        return default
    if not isinstance(value, str):
        raise ConfigError(f"{what} must be a string, got {value!r}")
    return value


def _pattern(value: object, where: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"Invalid regex in {where}: {value!r} is not a string")
    try:
        # A FutureWarning means the pattern has a character set Python reads
        # as plain text and a later version, or Rust's regex, as something
        # else (`[[a]` is an error in Rust). Refuse it, as Rust does.
        with warnings.catch_warnings():
            warnings.simplefilter("error", FutureWarning)
            re.compile(value)
    except (re.error, FutureWarning, RecursionError, OverflowError) as e:
        raise ConfigError(f"Invalid regex in {where}: {e}") from e
    return value


def load_config(config_path: Path) -> SentinelConfig:
    """Load and validate a sentinel YAML config file.

    Raises ConfigError for anything that is not a valid config, including a
    file that cannot be read, is not UTF-8 or is not YAML.
    """
    try:
        text = config_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"Failed to read config: {e}") from e
    try:
        raw = yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError) as e:
        raise ConfigError(f"Config is not valid YAML: {e}") from e
    if not isinstance(raw, dict):
        raise ConfigError("Config must be a YAML mapping")

    server_raw = _mapping(raw.get("server"), "'server'")
    host = server_raw.get("host", "127.0.0.1")
    port = server_raw.get("port", 9800)
    data_dir = server_raw.get("data_dir", "~/.config/sentinel/data")
    if not isinstance(host, str):
        raise ConfigError("server.host must be a string")
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise ConfigError(f"server.port must be a number from 0 to 65535, got {port!r}")
    if not isinstance(data_dir, str):
        raise ConfigError("server.data_dir must be a string")
    try:
        expanded = Path(data_dir).expanduser()
    except RuntimeError as e:  # ~name for a user that does not exist
        raise ConfigError(f"server.data_dir {data_dir!r}: {e}") from e
    server = ServerConfig(host=host, port=port, data_dir=expanded)

    fsm_raw = raw.get("fsm")
    if not fsm_raw:
        raise ConfigError("Config must have an 'fsm' section")
    fsm_raw = _mapping(fsm_raw, "'fsm'")

    initial_state = _name(fsm_raw.get("initial_state"), "initial_state")
    if not initial_state:
        raise ConfigError("FSM must have an 'initial_state'")

    states_raw = fsm_raw.get("states", {})
    if not states_raw:
        raise ConfigError("FSM must have at least one state")
    states_raw = _mapping(states_raw, "fsm.states")

    states: dict[str, StateConfig] = {}
    for name, state_data in states_raw.items():
        if not isinstance(state_data, dict):
            raise ConfigError(f"State '{name}' must be a mapping")
        patterns = _sequence(state_data.get("allowed_tools"), f"State '{name}' allowed_tools")
        for pattern in patterns:
            _pattern(pattern, f"state '{name}' allowed_tools")
        states[name] = StateConfig(
            name=name,
            description=_text(state_data.get("description"), "", f"State '{name}' description"),
            allowed_tools=patterns,
        )

    if initial_state not in states:
        raise ConfigError(f"initial_state '{initial_state}' is not a defined state")

    transitions: list[Transition] = []
    for t in _sequence(fsm_raw.get("transitions"), "fsm.transitions"):
        if not isinstance(t, dict):
            raise ConfigError(f"Transition must be a mapping: {t!r}")
        from_state = _name(t.get("from"), "Transition 'from'")
        to_state = _name(t.get("to"), "Transition 'to'")
        trigger = _text(t.get("trigger"), "manual", "Transition 'trigger'")

        if not from_state or not to_state:
            raise ConfigError(f"Transition must have 'from' and 'to': {t}")

        if from_state != "*" and from_state not in states:
            raise ConfigError(f"Transition from unknown state '{from_state}'")
        if to_state not in states:
            raise ConfigError(f"Transition to unknown state '{to_state}'")

        guards = []
        for g in _sequence(t.get("guards"), "Transition guards"):
            if not isinstance(g, dict) or g.get("field") is None or "pattern" not in g:
                raise ConfigError(f"Guard must have 'field' and 'pattern': {g}")
            guards.append(GuardCondition(
                field=_text(g["field"], "", "Guard 'field'"),
                pattern=_pattern(g["pattern"], "guard pattern"),
            ))

        transitions.append(Transition(
            from_state=from_state,
            to_state=to_state,
            trigger=trigger,
            guards=guards,
        ))

    return SentinelConfig(
        fsm=FSMConfig(initial_state=initial_state, states=states, transitions=transitions),
        server=server,
    )
