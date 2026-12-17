//! Property tests for the config loader: whatever the file holds, `load_config`
//! returns a config or a `ConfigError` with a message. It never panics, and a
//! config it accepts always satisfies the invariants the FSM relies on.

use proptest::prelude::*;
use regex::Regex;
use sentinel::config::{SentinelConfig, load_config};
use serde_json::{Map, Value};
use std::{fs, path::PathBuf};
use tempfile::TempDir;

const SAMPLE: &str = r#"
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
      allowed_tools: ["read", "bash", "multi_tool_use\\.parallel"]
  transitions:
    - { from: idle, to: planning, trigger: manual }
    - from: "*"
      to: idle
    - from: planning
      to: idle
      trigger: bash
      guards:
        - { field: command, pattern: "^(pnpm|npm)\\s+test" }
"#;

const KEYS: &[&str] = &[
    "server",
    "host",
    "port",
    "data_dir",
    "fsm",
    "initial_state",
    "states",
    "idle",
    "planning",
    "description",
    "allowed_tools",
    "transitions",
    "from",
    "to",
    "trigger",
    "guards",
    "field",
    "pattern",
];

fn write_bytes(bytes: &[u8]) -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("sentinel.yaml");
    fs::write(&path, bytes).unwrap();
    (dir, path)
}

/// Loads `bytes` as a config file and checks the result: an error must say
/// something, and an accepted config must be internally consistent.
fn check(bytes: &[u8]) -> Result<(), TestCaseError> {
    let (_dir, path) = write_bytes(bytes);
    match load_config(&path) {
        Ok(config) => check_invariants(&config),
        Err(error) => {
            prop_assert!(!error.to_string().trim().is_empty(), "empty error message");
            Ok(())
        }
    }
}

fn check_invariants(config: &SentinelConfig) -> Result<(), TestCaseError> {
    let fsm = &config.fsm;
    prop_assert!(!fsm.initial_state.is_empty());
    prop_assert!(fsm.states.contains_key(&fsm.initial_state));
    for (name, state) in &fsm.states {
        prop_assert_eq!(name, &state.name);
        for pattern in &state.allowed_tools {
            prop_assert!(
                Regex::new(pattern).is_ok(),
                "accepted bad regex {pattern:?}"
            );
        }
    }
    for transition in &fsm.transitions {
        prop_assert!(
            transition.from_state == "*" || fsm.states.contains_key(&transition.from_state)
        );
        prop_assert!(fsm.states.contains_key(&transition.to_state));
        for guard in &transition.guards {
            prop_assert!(Regex::new(&guard.pattern).is_ok());
        }
    }
    Ok(())
}

/// Random YAML-able trees built from the config's own vocabulary, so the
/// generator reaches deep into the loader instead of failing at the top.
fn yaml_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        (-1.0e6f64..1.0e6).prop_map(Value::from),
        prop::sample::select(KEYS).prop_map(|key| Value::from(key.to_string())),
        prop::sample::select(vec!["*", ".*", "(", "[", "a{2,1}", "\\", "(?=x)", "é", ""])
            .prop_map(|text| Value::from(text.to_string())),
        any::<String>().prop_map(Value::from),
    ];
    leaf.prop_recursive(5, 64, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
            prop::collection::vec((prop::sample::select(KEYS), inner), 0..6).prop_map(|entries| {
                let mut map = Map::new();
                for (key, value) in entries {
                    map.insert(key.to_string(), value);
                }
                Value::Object(map)
            }),
        ]
    })
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        check(&bytes)?;
    }

    #[test]
    fn arbitrary_text_never_panics(text in any::<String>()) {
        check(text.as_bytes())?;
    }

    #[test]
    fn truncated_sample_never_panics(cut in 0..SAMPLE.len()) {
        check(&SAMPLE.as_bytes()[..cut])?;
    }

    #[test]
    fn edited_sample_never_panics(
        position in 0..SAMPLE.len(),
        delete in 0usize..8,
        insert in "[ -~\\n\\t:{}\\[\\]\"'#&*!|>-]{0,8}",
    ) {
        let mut bytes = SAMPLE.as_bytes().to_vec();
        let end = (position + delete).min(bytes.len());
        bytes.splice(position..end, insert.bytes());
        check(&bytes)?;
    }

    #[test]
    fn config_shaped_trees_never_panic(
        tree in yaml_value(),
        wrap in any::<bool>(),
    ) {
        // Half the time put the tree under `fsm`, so the loader sees a mapping
        // with the right top-level key and random contents below it.
        let tree = if wrap {
            let mut map = Map::new();
            map.insert("fsm".to_string(), tree);
            Value::Object(map)
        } else {
            tree
        };
        let yaml = serde_yaml::to_string(&tree).unwrap();
        check(yaml.as_bytes())?;
    }

    #[test]
    fn valid_configs_load_as_written(
        names in prop::collection::btree_set("[a-z_é]{1,8}", 1..6),
        patterns in prop::collection::vec(
            prop::sample::select(vec![".*", "read", "bash|write", "multi_tool_use\\.parallel"]),
            0..4,
        ),
        edges in prop::collection::vec((any::<prop::sample::Index>(), any::<prop::sample::Index>()), 0..6),
        port in any::<u16>(),
    ) {
        let names: Vec<String> = names.into_iter().collect();
        let mut states = Map::new();
        for name in &names {
            states.insert(name.clone(), serde_json::json!({ "allowed_tools": patterns }));
        }
        let transitions: Vec<Value> = edges
            .iter()
            .map(|(from, to)| serde_json::json!({
                "from": names[from.index(names.len())],
                "to": names[to.index(names.len())],
            }))
            .collect();
        let doc = serde_json::json!({
            "server": { "port": port, "data_dir": "/tmp/sentinel-data" },
            "fsm": {
                "initial_state": names[0],
                "states": states,
                "transitions": transitions,
            },
        });
        let yaml = serde_yaml::to_string(&doc).unwrap();
        let (_dir, path) = write_bytes(yaml.as_bytes());
        let config = load_config(&path).map_err(|error| TestCaseError::fail(error.to_string()))?;
        check_invariants(&config)?;
        prop_assert_eq!(config.server.port, port);
        prop_assert_eq!(config.fsm.states.len(), names.len());
        prop_assert_eq!(config.fsm.transitions.len(), edges.len());
        for transition in &config.fsm.transitions {
            prop_assert_eq!(&transition.trigger, "manual");
        }
    }
}
