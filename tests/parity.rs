//! Runs the shared parity scenarios (tests/parity/scenarios.json) against the Rust server.
//!
//! tests/test_parity.py runs the same file against the Python server, and
//! tests/test_parity_live.py runs it against both servers as real processes and
//! cross-checks their receipt chains. Keep the matching rules here and in
//! tests/parity_support.py in step.

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use sentinel::{
    config::load_config,
    crypto::{generate_keypair, load_private_key, load_public_key},
    receipt::ReceiptChain,
    server::create_app,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use tempfile::TempDir;
use tower::ServiceExt;

const RECEIPT_FIELDS: [&str; 10] = [
    "event",
    "id",
    "prev_hash",
    "seq",
    "signature",
    "state",
    "timestamp",
    "tool_input_hash",
    "tool_name",
    "tool_output_hash",
];

fn parity_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/parity")
}

fn scenarios() -> Vec<Value> {
    let text = fs::read_to_string(parity_dir().join("scenarios.json")).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    doc["scenarios"].as_array().unwrap().clone()
}

/// Writes the shared config with a fresh data dir and generates keys.
fn write_config(dir: &TempDir) -> (PathBuf, PathBuf) {
    let text = fs::read_to_string(parity_dir().join("sentinel.yaml")).unwrap();
    let mut raw: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
    let data_dir = dir.path().join("data");
    raw["server"]["data_dir"] = serde_yaml::Value::String(data_dir.to_string_lossy().into_owned());
    let config_path = dir.path().join("sentinel.yaml");
    fs::write(&config_path, serde_yaml::to_string(&raw).unwrap()).unwrap();
    generate_keypair(&data_dir.join("keys")).unwrap();
    (config_path, data_dir)
}

async fn send(app: axum::Router, step: &Value) -> (StatusCode, Value) {
    let method = step["method"].as_str().unwrap();
    let path = step["path"].as_str().unwrap();
    let request = if method == "GET" {
        Request::builder().uri(path).body(Body::empty()).unwrap()
    } else {
        let body = match step.get("raw_body") {
            Some(raw) => raw.as_str().unwrap().to_string(),
            None => step["body"].to_string(),
        };
        Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// Every key in `expected` must be in `actual` with an equal value; objects recurse,
/// everything else (lists included) compares whole.
fn assert_subset(expected: &Value, actual: &Value, at: &str) {
    match expected {
        Value::Object(map) => {
            let actual_map = actual
                .as_object()
                .unwrap_or_else(|| panic!("{at}: expected an object, got {actual}"));
            for (key, value) in map {
                let got = actual_map
                    .get(key)
                    .unwrap_or_else(|| panic!("{at}: missing key {key:?} in {actual}"));
                assert_subset(value, got, &format!("{at}.{key}"));
            }
        }
        _ => assert_eq!(expected, actual, "{at}"),
    }
}

fn check_response(step: &Value, status: StatusCode, body: &Value, at: &str) {
    let expect = &step["expect"];
    assert_eq!(
        status.as_u16() as u64,
        expect["status"].as_u64().unwrap(),
        "{at}: body {body}"
    );
    if let Some(json) = expect.get("json") {
        assert_subset(json, body, at);
    }
    if let Some(prefixes) = expect.get("prefix").and_then(Value::as_object) {
        for (key, prefix) in prefixes {
            let got = body[key].as_str().unwrap_or("");
            assert!(
                got.starts_with(prefix.as_str().unwrap()),
                "{at}.{key}: {got:?} does not start with {prefix}"
            );
        }
    }
}

fn is_sha256_hex(value: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        text.len() == 64
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn read_chain(path: &Path) -> Vec<Value> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn check_receipts(expected: &Value, actual: &[Value], at: &str) {
    let expected = expected.as_array().unwrap();
    assert_eq!(actual.len(), expected.len(), "{at}: receipt count");
    for (i, (want, got)) in expected.iter().zip(actual).enumerate() {
        let here = format!("{at}[{i}]");
        let mut keys = got.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        keys.sort();
        assert_eq!(keys, RECEIPT_FIELDS, "{here}: receipt fields");
        assert!(is_sha256_hex(&got["tool_input_hash"]), "{here}: input hash");
        assert!(is_sha256_hex(&got["prev_hash"]), "{here}: prev_hash");
        for (key, value) in want.as_object().unwrap() {
            if key == "tool_output_hash" && value == "*" {
                assert!(is_sha256_hex(&got[key]), "{here}.{key}");
            } else {
                assert_eq!(&got[key], value, "{here}.{key}");
            }
        }
    }
}

/// Session key to receipt log, from data_dir/sessions.jsonl.
fn session_chain_paths(data_dir: &Path) -> BTreeMap<String, PathBuf> {
    read_chain(&data_dir.join("sessions.jsonl"))
        .into_iter()
        .map(|entry| {
            (
                entry["key"].as_str().unwrap().to_string(),
                PathBuf::from(entry["path"].as_str().unwrap()),
            )
        })
        .collect()
}

fn check_chains(scenario: &Value, data_dir: &Path) -> Vec<PathBuf> {
    let name = scenario["name"].as_str().unwrap();
    let main = data_dir.join("receipts.jsonl");
    check_receipts(
        &scenario["chain"],
        &read_chain(&main),
        &format!("{name}.chain"),
    );
    let mut paths = Vec::new();
    if main.exists() {
        paths.push(main);
    }

    let sessions = session_chain_paths(data_dir);
    let empty = serde_json::Map::new();
    let expected = scenario
        .get("sessions")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    assert_eq!(
        sessions.keys().collect::<Vec<_>>(),
        expected.keys().collect::<Vec<_>>(),
        "{name}: sessions"
    );
    for (key, receipts) in expected {
        let path = &sessions[key];
        check_receipts(
            receipts,
            &read_chain(path),
            &format!("{name}.sessions[{key}]"),
        );
        paths.push(path.clone());
    }
    paths
}

async fn run_scenario(scenario: &Value) {
    let name = scenario["name"].as_str().unwrap();
    let dir = TempDir::new().unwrap();
    let (config_path, data_dir) = write_config(&dir);
    let app = create_app(load_config(&config_path).unwrap()).unwrap();

    for (i, step) in scenario["steps"].as_array().unwrap().iter().enumerate() {
        let at = format!("{name} step {i} {} {}", step["method"], step["path"]);
        let (status, body) = send(app.clone(), step).await;
        check_response(step, status, &body, &at);
    }

    let keys = data_dir.join("keys");
    for path in check_chains(scenario, &data_dir) {
        let chain = ReceiptChain::new(
            path.clone(),
            load_private_key(&keys.join("sentinel.key")).unwrap(),
            load_public_key(&keys.join("sentinel.pub")).unwrap(),
        )
        .unwrap();
        let (valid, _, message) = chain.verify_chain();
        assert!(valid, "{name}: {}: {message}", path.display());
    }
}

#[tokio::test]
async fn every_shared_scenario_passes() {
    let scenarios = scenarios();
    assert!(
        scenarios.len() >= 7,
        "scenarios.json went missing or shrank"
    );
    for scenario in &scenarios {
        run_scenario(scenario).await;
    }
}

// --- Committed chains (tests/parity/chains/) --------------------------------
//
// python.jsonl was written by the Python server and rust.jsonl by the Rust
// server, with the same key and requests (tests/make_parity_chains.py).
// tests/test_parity_chains.py runs the same checks with the Python verifier.

const TAMPER_KINDS: [&str; 4] = [
    "edit_tool_name",
    "edit_input_hash",
    "delete_receipt",
    "swap_receipts",
];

fn chains_dir() -> PathBuf {
    parity_dir().join("chains")
}

fn chain_lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(str::to_string)
        .collect()
}

/// Same edits as `tamper` in tests/parity_support.py; receipt 1 is the one touched.
fn tamper(lines: &[String], kind: &str) -> Vec<String> {
    assert!(lines.len() >= 3, "tampering needs at least three receipts");
    let mut lines = lines.to_vec();
    match kind {
        "edit_tool_name" | "edit_input_hash" => {
            let mut receipt: Value = serde_json::from_str(&lines[1]).unwrap();
            if kind == "edit_tool_name" {
                let name = if receipt["tool_name"] == "rm" {
                    "ls"
                } else {
                    "rm"
                };
                receipt["tool_name"] = Value::String(name.to_string());
            } else {
                receipt["tool_input_hash"] = Value::String("0".repeat(64));
            }
            lines[1] = receipt.to_string();
        }
        "delete_receipt" => {
            lines.remove(1);
        }
        "swap_receipts" => lines.swap(1, 2),
        _ => panic!("unknown tamper kind {kind}"),
    }
    lines
}

/// Verification only needs the public key; the private key passed here is a throwaway.
fn verify_with_rust(path: &Path) -> (bool, i64, String) {
    let public_key = load_public_key(&chains_dir().join("sentinel.pub")).unwrap();
    let throwaway = TempDir::new().unwrap();
    let (private_key, _) = generate_keypair(throwaway.path()).unwrap();
    ReceiptChain::new(path.to_path_buf(), private_key, public_key)
        .unwrap()
        .verify_chain()
}

#[test]
fn chains_from_both_implementations_verify() {
    for name in ["python.jsonl", "rust.jsonl"] {
        let path = chains_dir().join(name);
        let (valid, last_seq, message) = verify_with_rust(&path);
        assert!(valid, "{name}: {message}");
        assert_eq!(last_seq as usize, chain_lines(&path).len() - 1, "{name}");
    }
}

/// Known format difference, documented under "Python and Rust" in the README:
/// Python signs non-ASCII characters as \uXXXX escapes, Rust signs raw UTF-8,
/// so a non-ASCII receipt verifies only with the implementation that wrote it.
/// If this starts failing, the formats were aligned: update the README too.
#[test]
fn non_ascii_chains_verify_only_where_written() {
    let (valid, _, message) = verify_with_rust(&chains_dir().join("rust-nonascii.jsonl"));
    assert!(valid, "rust-nonascii.jsonl: {message}");

    let (valid, last_seq, message) = verify_with_rust(&chains_dir().join("python-nonascii.jsonl"));
    assert!(!valid);
    assert_eq!(last_seq, -1);
    assert_eq!(message, "Seq 0: invalid signature");
}

#[test]
fn tampered_chains_are_reported_broken() {
    let dir = TempDir::new().unwrap();
    for name in ["python.jsonl", "rust.jsonl"] {
        let lines = chain_lines(&chains_dir().join(name));
        for kind in TAMPER_KINDS {
            let path = dir.path().join(format!("{kind}-{name}"));
            fs::write(&path, tamper(&lines, kind).join("\n") + "\n").unwrap();
            let (valid, last_seq, message) = verify_with_rust(&path);
            assert!(!valid, "{name} {kind}: still valid");
            assert_eq!(last_seq, 0, "{name} {kind}: {message}");
            assert!(message.starts_with("Seq "), "{name} {kind}: {message}");
        }
    }
}

/// The Rust server hashes tool inputs to the values in tests/parity/hashes.json.
/// Cases with a "why" are known differences from Python (see the README).
#[test]
fn input_hashes_match_the_shared_table() {
    let text = fs::read_to_string(parity_dir().join("hashes.json")).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    let dir = TempDir::new().unwrap();
    let (private_key, public_key) = generate_keypair(&dir.path().join("keys")).unwrap();
    let mut chain = ReceiptChain::new(dir.path().join("r.jsonl"), private_key, public_key).unwrap();
    for case in doc["cases"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let value: Value = serde_json::from_str(input).unwrap();
        let receipt = chain
            .append("t", &value, Some(&value), "idle", "e")
            .unwrap();
        assert_eq!(receipt.tool_input_hash, case["rust"], "{input}");
        assert_eq!(receipt.tool_output_hash.as_deref(), case["rust"].as_str());
        assert_eq!(
            case["python"] == case["rust"],
            case.get("why").is_none(),
            "{input}"
        );
    }
}
