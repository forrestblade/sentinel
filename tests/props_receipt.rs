//! Property tests for signing, receipt chains and the chain reader behind
//! `sentinel verify` and `sentinel audit`. Text is drawn from all of Unicode,
//! so non-ASCII names, states and inputs are covered as well as ASCII.

use ed25519_dalek::SigningKey;
use proptest::prelude::*;
use sentinel::{
    crypto::{PrivateKey, PublicKey, sign, verify},
    receipt::{Receipt, ReceiptChain},
};
use serde_json::{Map, Value};
use std::{fs, path::PathBuf};
use tempfile::TempDir;

fn keys(seed: u8) -> (PrivateKey, PublicKey) {
    let private_key = SigningKey::from_bytes(&[seed; 32]);
    let public_key = private_key.verifying_key();
    (private_key, public_key)
}

fn open_chain(path: PathBuf) -> Result<ReceiptChain, String> {
    let (private_key, public_key) = keys(7);
    ReceiptChain::new(path, private_key, public_key).map_err(|error| error.to_string())
}

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        any::<f64>()
            .prop_filter("JSON has no NaN or infinity", |x| x.is_finite())
            .prop_map(Value::from),
        any::<String>().prop_map(Value::from),
    ];
    leaf.prop_recursive(4, 32, 5, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::btree_map(any::<String>(), inner, 0..4)
                .prop_map(|map| Value::Object(map.into_iter().collect::<Map<_, _>>())),
        ]
    })
}

#[derive(Debug, Clone)]
struct Entry {
    tool_name: String,
    input: Value,
    output: Option<Value>,
    state: String,
    event: String,
}

fn entry() -> impl Strategy<Value = Entry> {
    (
        any::<String>(),
        json_value(),
        prop::option::of(json_value()),
        any::<String>(),
        prop::sample::select(vec![
            "gate_allow",
            "gate_deny",
            "post_receipt",
            "transition",
        ]),
    )
        .prop_map(|(tool_name, input, output, state, event)| Entry {
            tool_name,
            input,
            output,
            state,
            event: event.to_string(),
        })
}

/// Writes `entries` as a chain in a fresh directory.
fn write_chain(entries: &[Entry]) -> (TempDir, PathBuf, Vec<Receipt>) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("receipts.jsonl");
    let mut chain = open_chain(path.clone()).unwrap();
    let receipts = entries
        .iter()
        .map(|entry| {
            chain
                .append(
                    &entry.tool_name,
                    &entry.input,
                    entry.output.as_ref(),
                    &entry.state,
                    &entry.event,
                )
                .unwrap()
        })
        .collect();
    (dir, path, receipts)
}

fn parse_all(text: &str) -> Option<Vec<Receipt>> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Receipt>(line.trim()).ok())
        .collect()
}

proptest! {
    #[test]
    fn sign_then_verify_passes(data in prop::collection::vec(any::<u8>(), 0..256), seed in any::<u8>()) {
        let (private_key, public_key) = keys(seed);
        let signature = sign(&private_key, &data);
        prop_assert!(verify(&public_key, &data, &signature));
    }

    #[test]
    fn changed_data_fails_verify(
        data in prop::collection::vec(any::<u8>(), 1..256),
        index in any::<prop::sample::Index>(),
        delta in 1u8..=255,
    ) {
        let (private_key, public_key) = keys(1);
        let signature = sign(&private_key, &data);
        let mut changed = data.clone();
        let i = index.index(changed.len());
        changed[i] = changed[i].wrapping_add(delta);
        prop_assert!(!verify(&public_key, &changed, &signature));
    }

    #[test]
    fn changed_signature_fails_verify(
        data in prop::collection::vec(any::<u8>(), 0..64),
        index in any::<prop::sample::Index>(),
        replacement in 0x20u8..0x7f,
    ) {
        let (private_key, public_key) = keys(2);
        let signature = sign(&private_key, &data);
        let mut bytes = signature.clone().into_bytes();
        let i = index.index(bytes.len());
        prop_assume!(bytes[i] != replacement);
        bytes[i] = replacement;
        let changed = String::from_utf8(bytes).unwrap();
        prop_assert!(!verify(&public_key, &data, &changed));
    }

    #[test]
    fn verify_rejects_any_signature_text(data in prop::collection::vec(any::<u8>(), 0..64), text in any::<String>()) {
        let (_, public_key) = keys(3);
        prop_assert!(!verify(&public_key, &data, &text));
    }

    #[test]
    fn appended_chain_verifies(entries in prop::collection::vec(entry(), 1..6)) {
        let (_dir, path, receipts) = write_chain(&entries);
        let chain = open_chain(path.clone()).unwrap();
        let (valid, last, message) = chain.verify_chain();
        prop_assert!(valid, "{message}");
        prop_assert_eq!(last, receipts.len() as i64 - 1);
        prop_assert_eq!(chain.length(), receipts.len() as i64);

        // The file holds exactly what append returned, in order.
        let text = fs::read_to_string(&path).unwrap();
        prop_assert_eq!(parse_all(&text), Some(receipts.clone()));
        let mut listed = chain.get_receipts(None, None, None, None);
        listed.reverse();
        prop_assert_eq!(listed, receipts);
    }

    #[test]
    fn reopened_chain_keeps_verifying(
        first in prop::collection::vec(entry(), 1..4),
        second in prop::collection::vec(entry(), 1..4),
    ) {
        let (_dir, path, _) = write_chain(&first);
        let mut chain = open_chain(path.clone()).unwrap();
        for entry in &second {
            chain
                .append(&entry.tool_name, &entry.input, entry.output.as_ref(), &entry.state, &entry.event)
                .unwrap();
        }
        let (valid, last, message) = open_chain(path).unwrap().verify_chain();
        prop_assert!(valid, "{message}");
        prop_assert_eq!(last, (first.len() + second.len()) as i64 - 1);
    }

    /// Any one-byte change inside a receipt line either fails verification or
    /// leaves every receipt exactly as signed (for example `\u001f` written as
    /// `\u001F`, which is the same string).
    #[test]
    fn one_byte_change_fails_verify(
        entries in prop::collection::vec(entry(), 1..4),
        line_index in any::<prop::sample::Index>(),
        byte_index in any::<prop::sample::Index>(),
        replacement in any::<u8>(),
    ) {
        let (_dir, path, receipts) = write_chain(&entries);
        let text = fs::read_to_string(&path).unwrap();
        let mut lines: Vec<Vec<u8>> = text.lines().map(|line| line.as_bytes().to_vec()).collect();
        let line = &mut lines[line_index.index(receipts.len())];
        let i = byte_index.index(line.len());
        prop_assume!(line[i] != replacement);
        line[i] = replacement;
        let mut changed = lines.join(&b'\n');
        changed.push(b'\n');
        fs::write(&path, &changed).unwrap();

        let (valid, _, _) = open_chain_lenient(&path).verify_chain();
        if valid {
            let parsed = String::from_utf8(changed).ok().and_then(|text| parse_all(&text));
            prop_assert_eq!(parsed, Some(receipts), "a changed receipt verified");
        }
    }

}

/// A chain over `path` whose own tail is not read, so damaged files can be
/// verified: the file is moved aside while the chain opens, then put back.
fn open_chain_lenient(path: &PathBuf) -> ReceiptChain {
    let aside = path.with_extension("aside");
    fs::rename(path, &aside).unwrap();
    let chain = open_chain(path.clone()).unwrap();
    fs::rename(&aside, path).unwrap();
    chain
}
