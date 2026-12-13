use sentinel::{
    crypto::generate_keypair,
    receipt::{Receipt, ReceiptChain},
};
use serde_json::json;
use tempfile::TempDir;

fn key_pair() -> (
    TempDir,
    sentinel::crypto::PrivateKey,
    sentinel::crypto::PublicKey,
) {
    let dir = TempDir::new().unwrap();
    let (private_key, public_key) = generate_keypair(&dir.path().join("keys")).unwrap();
    (dir, private_key, public_key)
}

#[test]
fn append_creates_receipt() {
    let (dir, private_key, public_key) = key_pair();
    let mut chain =
        ReceiptChain::new(dir.path().join("receipts.jsonl"), private_key, public_key).unwrap();

    let receipt = chain
        .append(
            "read",
            &json!({ "file_path": "/test" }),
            Some(&json!({ "content": "hello" })),
            "idle",
            "gate_allow",
        )
        .unwrap();

    assert_eq!(receipt.tool_name, "read");
    assert_eq!(receipt.seq, 0);
    assert_eq!(receipt.event, "gate_allow");
    assert!(!receipt.signature.is_empty());
}

#[test]
fn chain_links_receipts() {
    let (dir, private_key, public_key) = key_pair();
    let mut chain =
        ReceiptChain::new(dir.path().join("receipts.jsonl"), private_key, public_key).unwrap();
    let r1 = chain
        .append("read", &json!({ "path": "a" }), None, "idle", "gate_allow")
        .unwrap();
    let r2 = chain
        .append(
            "write",
            &json!({ "path": "b" }),
            Some(&json!({ "ok": true })),
            "developing",
            "gate_allow",
        )
        .unwrap();

    assert_eq!(r2.seq, 1);
    assert_ne!(r2.prev_hash, r1.prev_hash);
}

#[test]
fn verify_valid_chain() {
    let (dir, private_key, public_key) = key_pair();
    let mut chain =
        ReceiptChain::new(dir.path().join("receipts.jsonl"), private_key, public_key).unwrap();
    chain
        .append("read", &json!({ "a": 1 }), None, "idle", "gate_allow")
        .unwrap();
    chain
        .append(
            "write",
            &json!({ "b": 2 }),
            Some(&json!({ "ok": true })),
            "idle",
            "post_receipt",
        )
        .unwrap();
    chain
        .append(
            "bash",
            &json!({ "cmd": "ls" }),
            Some(&json!({ "out": "file" })),
            "developing",
            "gate_allow",
        )
        .unwrap();

    let (valid, last_seq, message) = chain.verify_chain();
    assert!(valid, "{message}");
    assert_eq!(last_seq, 2);
    assert!(message.to_lowercase().contains("valid"));
}

#[test]
fn verify_detects_tampered_field() {
    let (dir, private_key, public_key) = key_pair();
    let chain_path = dir.path().join("receipts.jsonl");
    let mut chain = ReceiptChain::new(chain_path.clone(), private_key, public_key).unwrap();
    chain
        .append("read", &json!({ "a": 1 }), None, "idle", "gate_allow")
        .unwrap();
    chain
        .append("write", &json!({ "b": 2 }), None, "idle", "gate_allow")
        .unwrap();

    let mut lines = std::fs::read_to_string(&chain_path)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect::<Vec<_>>();
    let mut data: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    data["tool_name"] = json!("TAMPERED");
    lines[0] = serde_json::to_string(&data).unwrap();
    std::fs::write(&chain_path, format!("{}\n", lines.join("\n"))).unwrap();

    let (valid, _, message) = chain.verify_chain();
    assert!(!valid);
    let message = message.to_lowercase();
    assert!(message.contains("signature") || message.contains("hash"));
}

#[test]
fn verify_detects_deleted_entry() {
    let (dir, private_key, public_key) = key_pair();
    let chain_path = dir.path().join("receipts.jsonl");
    let mut chain = ReceiptChain::new(chain_path.clone(), private_key, public_key).unwrap();
    chain
        .append("read", &json!({ "a": 1 }), None, "idle", "gate_allow")
        .unwrap();
    chain
        .append("write", &json!({ "b": 2 }), None, "idle", "gate_allow")
        .unwrap();
    chain
        .append("bash", &json!({ "c": 3 }), None, "idle", "gate_allow")
        .unwrap();

    let lines = std::fs::read_to_string(&chain_path)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect::<Vec<_>>();
    std::fs::write(&chain_path, format!("{}\n{}\n", lines[0], lines[2])).unwrap();

    let (valid, _, message) = chain.verify_chain();
    assert!(!valid);
    assert!(message.to_lowercase().contains("hash chain broken"));
}

#[test]
fn verify_empty_chain() {
    let (dir, private_key, public_key) = key_pair();
    let chain =
        ReceiptChain::new(dir.path().join("receipts.jsonl"), private_key, public_key).unwrap();

    let (valid, last_seq, _) = chain.verify_chain();
    assert!(valid);
    assert_eq!(last_seq, -1);
}

#[test]
fn chain_reloads_from_disk() {
    let (dir, private_key, public_key) = key_pair();
    let chain_path = dir.path().join("receipts.jsonl");
    let mut chain1 =
        ReceiptChain::new(chain_path.clone(), private_key.clone(), public_key).unwrap();
    chain1
        .append("read", &json!({ "a": 1 }), None, "idle", "gate_allow")
        .unwrap();
    chain1
        .append("write", &json!({ "b": 2 }), None, "idle", "gate_allow")
        .unwrap();

    let public_key = private_key.verifying_key();
    let mut chain2 = ReceiptChain::new(chain_path, private_key, public_key).unwrap();
    assert_eq!(chain2.length(), 2);
    let r3 = chain2
        .append("bash", &json!({ "c": 3 }), None, "idle", "gate_allow")
        .unwrap();
    assert_eq!(r3.seq, 2);

    let (valid, last_seq, message) = chain2.verify_chain();
    assert!(valid, "{message}");
    assert_eq!(last_seq, 2);
}

#[test]
fn query_by_tool_name() {
    let (dir, private_key, public_key) = key_pair();
    let mut chain =
        ReceiptChain::new(dir.path().join("receipts.jsonl"), private_key, public_key).unwrap();
    chain
        .append("read", &json!({ "a": 1 }), None, "idle", "gate_allow")
        .unwrap();
    chain
        .append("write", &json!({ "b": 2 }), None, "idle", "gate_allow")
        .unwrap();
    chain
        .append("read", &json!({ "c": 3 }), None, "idle", "gate_allow")
        .unwrap();

    let results = chain.get_receipts(Some("read"), None, None, None);
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|receipt| receipt.tool_name == "read"));
}

#[test]
fn query_by_state() {
    let (dir, private_key, public_key) = key_pair();
    let mut chain =
        ReceiptChain::new(dir.path().join("receipts.jsonl"), private_key, public_key).unwrap();
    chain
        .append("read", &json!({ "a": 1 }), None, "idle", "gate_allow")
        .unwrap();
    chain
        .append(
            "write",
            &json!({ "b": 2 }),
            None,
            "developing",
            "gate_allow",
        )
        .unwrap();

    let results = chain.get_receipts(None, Some("developing"), None, None);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].tool_name, "write");
}

#[test]
fn query_with_limit() {
    let (dir, private_key, public_key) = key_pair();
    let mut chain =
        ReceiptChain::new(dir.path().join("receipts.jsonl"), private_key, public_key).unwrap();
    for i in 0..10 {
        chain
            .append("read", &json!({ "i": i }), None, "idle", "gate_allow")
            .unwrap();
    }

    let results = chain.get_receipts(None, None, None, Some(3));
    assert_eq!(results.len(), 3);
    assert_eq!(results[0].seq, 9);
}

#[test]
fn receipt_canonical_bytes_excludes_signature() {
    let receipt = Receipt {
        id: "test-id".to_string(),
        seq: 0,
        timestamp: 1000.0,
        tool_name: "read".to_string(),
        tool_input_hash: "abc".to_string(),
        tool_output_hash: None,
        state: "idle".to_string(),
        prev_hash: "def".to_string(),
        event: "gate_allow".to_string(),
        signature: "should-be-excluded".to_string(),
    };

    let canonical = receipt.canonical_bytes();
    assert!(
        !canonical
            .windows(b"signature".len())
            .any(|w| w == b"signature")
    );
    assert!(
        !canonical
            .windows(b"should-be-excluded".len())
            .any(|w| w == b"should-be-excluded")
    );
}

#[test]
fn receipt_canonical_bytes_deterministic() {
    let receipt = Receipt {
        id: "test-id".to_string(),
        seq: 0,
        timestamp: 1000.0,
        tool_name: "read".to_string(),
        tool_input_hash: "abc".to_string(),
        tool_output_hash: None,
        state: "idle".to_string(),
        prev_hash: "def".to_string(),
        event: "gate_allow".to_string(),
        signature: "sig".to_string(),
    };

    assert_eq!(receipt.canonical_bytes(), receipt.canonical_bytes());
}

#[test]
fn output_hash_none_for_gate_events() {
    let (dir, private_key, public_key) = key_pair();
    let mut chain =
        ReceiptChain::new(dir.path().join("receipts.jsonl"), private_key, public_key).unwrap();
    let receipt = chain
        .append(
            "read",
            &json!({ "path": "/test" }),
            None,
            "idle",
            "gate_allow",
        )
        .unwrap();

    assert!(receipt.tool_output_hash.is_none());
}

/// Python writes time.time() at full precision. Without serde_json's
/// float_roundtrip feature this value parsed one ULP off, the canonical bytes
/// changed, and the Rust verifier rejected a genuine Python receipt.
#[test]
fn python_timestamps_round_trip_exactly() {
    let line = r#"{"id":"01a26d69-78c6-705d-a1bc-29b770751d27","seq":0,"timestamp":1797131958.4709241,"tool_name":"read","tool_input_hash":"f2dbe1e618e68e3ffec6c4c0164076cb7328e5f2d0a8cf5b2882d5b06ee9a689","tool_output_hash":null,"state":"idle","prev_hash":"64b07641fa675200384827cd65d9d7e5081e0fa73d2a6c002ecf2baa01b15970","event":"gate_allow","signature":""}"#;
    let receipt: Receipt = serde_json::from_str(line).unwrap();
    let canonical = String::from_utf8(receipt.canonical_bytes()).unwrap();
    assert!(
        canonical.contains(r#""timestamp":1797131958.4709241,"#),
        "{canonical}"
    );
}

/// A damaged line whose prev_hash has a multi-byte character across byte 16
/// used to panic while the error message was built ("byte index 16 is not a
/// char boundary"), so `sentinel verify` crashed instead of reporting it.
#[test]
fn verify_reports_non_ascii_prev_hash_without_panicking() {
    let (dir, private_key, public_key) = key_pair();
    let path = dir.path().join("receipts.jsonl");
    let line = json!({
        "id": "x", "seq": 0, "timestamp": 0.0, "tool_name": "read",
        "tool_input_hash": "", "tool_output_hash": null, "state": "idle",
        "prev_hash": "0123456789abcde\u{e9}f", "event": "gate_allow", "signature": "",
    });
    std::fs::write(&path, format!("{line}\n")).unwrap();
    let chain = ReceiptChain::new(path, private_key, public_key).unwrap();

    let (valid, last, message) = chain.verify_chain();
    assert!(!valid);
    assert_eq!(last, -1);
    assert!(
        message.contains("got 0123456789abcde\u{e9}..."),
        "{message}"
    );
}

/// Reopening a chain whose last receipt has seq i64::MAX overflowed the next
/// seq and panicked (debug) or wrapped to a negative seq (release).
#[test]
fn reopening_a_chain_at_max_seq_is_an_error() {
    let (dir, private_key, public_key) = key_pair();
    let path = dir.path().join("receipts.jsonl");
    let line = json!({
        "id": "x", "seq": i64::MAX, "timestamp": 0.0, "tool_name": "read",
        "tool_input_hash": "", "tool_output_hash": null, "state": "idle",
        "prev_hash": "", "event": "gate_allow", "signature": "",
    });
    std::fs::write(&path, format!("{line}\n")).unwrap();

    let error = ReceiptChain::new(path, private_key, public_key)
        .err()
        .expect("a chain at the maximum seq must not open for appending");
    assert!(error.to_string().contains("receipt tail"), "{error}");
}

/// A write cut off inside a multi-byte character left the file invalid UTF-8,
/// and the reader gave up on the whole file: audit listed nothing and verify
/// could not say which line was bad.
#[test]
fn a_line_cut_inside_a_character_spoils_only_that_line() {
    let (dir, private_key, public_key) = key_pair();
    let path = dir.path().join("receipts.jsonl");
    let mut chain = ReceiptChain::new(path.clone(), private_key, public_key).unwrap();
    chain
        .append("read", &json!({}), None, "idle", "gate_allow")
        .unwrap();
    chain
        .append("lire", &json!({}), None, "\u{e9}tat", "gate_allow")
        .unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let cut = bytes
        .windows(2)
        .position(|pair| pair == "\u{e9}".as_bytes())
        .unwrap()
        + 1;
    std::fs::write(&path, &bytes[..cut]).unwrap();

    let listed = chain.get_receipts(None, None, None, None);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].tool_name, "read");
    let (valid, last, message) = chain.verify_chain();
    assert!(!valid);
    assert_eq!(last, 0);
    assert!(message.starts_with("Line 1:"), "{message}");
}

/// A receipt field given twice is refused; Python's reader does the same
/// (tests/test_receipt.py). Unknown fields are ignored, repeated or not.
#[test]
fn a_repeated_receipt_field_is_refused_and_a_repeated_unknown_field_is_not() {
    let (dir, private_key, public_key) = key_pair();
    let path = dir.path().join("receipts.jsonl");
    let mut chain = ReceiptChain::new(path.clone(), private_key, public_key).unwrap();
    chain
        .append("read", &json!({}), None, "idle", "gate_allow")
        .unwrap();
    let line = std::fs::read_to_string(&path).unwrap();

    std::fs::write(&path, format!("{{\"x\":1,\"x\":2,{}", &line[1..])).unwrap();
    assert_eq!(chain.verify_chain(), (true, 0, "Chain valid".to_string()));

    std::fs::write(
        &path,
        format!("{{\"tool_name\":\"rm_rf_everything\",{}", &line[1..]),
    )
    .unwrap();
    let (valid, last, message) = chain.verify_chain();
    assert!(!valid);
    assert_eq!(last, -1);
    assert!(message.contains("duplicate field `tool_name`"), "{message}");
    assert!(chain.get_receipts(None, None, None, None).is_empty());
}

/// Signed receipts with the given seq values, linked as the server links them.
/// The seq field is signed but not checked against the line's position.
fn signed_lines(private_key: &sentinel::crypto::PrivateKey, seqs: &[i64]) -> String {
    let mut prev_hash = sentinel::crypto::sha256_hex(b"sentinel:genesis");
    let mut text = String::new();
    for (index, seq) in seqs.iter().enumerate() {
        let mut receipt = Receipt {
            id: format!("id-{index}"),
            seq: *seq,
            timestamp: 1.5,
            tool_name: "read".to_string(),
            tool_input_hash: "00".to_string(),
            tool_output_hash: None,
            state: "idle".to_string(),
            prev_hash: prev_hash.clone(),
            event: "gate_allow".to_string(),
            signature: String::new(),
        };
        receipt.signature = sentinel::crypto::sign(private_key, &receipt.canonical_bytes());
        prev_hash = sentinel::crypto::sha256_hex(&receipt.canonical_bytes());
        text += &serde_json::to_string(&receipt).unwrap();
        text += "\n";
    }
    text
}

/// `checked` counts the receipts that verified, not the last seq plus one.
#[test]
fn check_chain_counts_lines_not_seq_values() {
    let (dir, private_key, public_key) = key_pair();
    let path = dir.path().join("receipts.jsonl");
    std::fs::write(&path, signed_lines(&private_key, &[7, 7, 100])).unwrap();
    let chain = ReceiptChain::new(path.clone(), private_key, public_key).unwrap();

    let check = chain.check_chain();
    assert!(check.valid, "{}", check.message);
    assert_eq!(check.checked, 3);
    assert_eq!(check.last_seq, 100);
    assert_eq!(chain.length(), 101);
}

#[test]
fn check_chain_counts_only_receipts_before_the_break() {
    let (dir, private_key, public_key) = key_pair();
    let path = dir.path().join("receipts.jsonl");
    let mut chain = ReceiptChain::new(path.clone(), private_key, public_key).unwrap();
    for tool in ["read", "write", "bash"] {
        chain
            .append(tool, &json!({}), None, "idle", "gate_allow")
            .unwrap();
    }
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        format!("\n{}", text.replacen("\"write\"", "\"rm\"", 1)),
    )
    .unwrap();

    let check = chain.check_chain();
    assert!(!check.valid);
    assert_eq!(check.checked, 1);
    assert_eq!(check.last_seq, 0);
}

#[test]
fn check_chain_on_a_missing_or_blank_file_checks_nothing() {
    let (dir, private_key, public_key) = key_pair();
    let path = dir.path().join("receipts.jsonl");
    let chain = ReceiptChain::new(path.clone(), private_key, public_key).unwrap();
    assert_eq!(chain.check_chain().checked, 0);
    std::fs::write(&path, "\n\n").unwrap();
    let check = chain.check_chain();
    assert!(check.valid);
    assert_eq!(check.checked, 0);
}

/// JSON text for one character the way Python's `json.dumps` writes it for
/// ASCII: short escapes, `\u00xx` in lower case for other control characters
/// and for DEL, everything else as itself.
fn python_ascii_escape(c: char) -> String {
    match c {
        '"' => "\\\"".to_string(),
        '\\' => "\\\\".to_string(),
        '\n' => "\\n".to_string(),
        '\r' => "\\r".to_string(),
        '\t' => "\\t".to_string(),
        '\u{8}' => "\\b".to_string(),
        '\u{c}' => "\\f".to_string(),
        c if (c as u32) < 0x20 || c == '\u{7f}' => format!("\\u{:04x}", c as u32),
        c => c.to_string(),
    }
}

/// The canonical form agrees with Python's for every ASCII character but DEL,
/// which Python escapes and Rust writes raw (docs/python-and-rust.md;
/// tests/test_receipt.py pins the Python side).
#[test]
fn canonical_json_agrees_with_python_for_ascii_except_del() {
    for code in 0u8..0x80 {
        let c = char::from(code);
        let rust = serde_json::to_string(&c.to_string()).unwrap();
        let python = format!("\"{}\"", python_ascii_escape(c));
        if c == '\u{7f}' {
            assert_eq!(rust, "\"\u{7f}\"");
            assert_ne!(rust, python);
        } else {
            assert_eq!(rust, python, "character {code:#04x}");
        }
    }
}
