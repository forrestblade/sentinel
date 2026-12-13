use crate::{
    crypto::{PrivateKey, PublicKey, sha256_hex, sign, verify},
    uuid7::uuid7,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, error::Error, fmt, fs, path::PathBuf, time::SystemTime};

const GENESIS_SEED: &str = "sentinel:genesis";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub id: String,
    pub seq: i64,
    pub timestamp: f64,
    pub tool_name: String,
    pub tool_input_hash: String,
    pub tool_output_hash: Option<String>,
    pub state: String,
    pub prev_hash: String,
    pub event: String,
    pub signature: String,
}

impl Receipt {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut fields = BTreeMap::new();
        fields.insert("event", serde_json::json!(self.event));
        fields.insert("id", serde_json::json!(self.id));
        fields.insert("prev_hash", serde_json::json!(self.prev_hash));
        fields.insert("seq", serde_json::json!(self.seq));
        fields.insert("state", serde_json::json!(self.state));
        fields.insert("timestamp", serde_json::json!(self.timestamp));
        fields.insert("tool_input_hash", serde_json::json!(self.tool_input_hash));
        fields.insert("tool_name", serde_json::json!(self.tool_name));
        fields.insert("tool_output_hash", serde_json::json!(self.tool_output_hash));
        serde_json::to_vec(&fields).expect("receipt canonical JSON serialization cannot fail")
    }
}

#[derive(Debug)]
pub struct ReceiptError(String);

impl ReceiptError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for ReceiptError {}

/// The result of checking a chain file.
#[derive(Debug, Clone, PartialEq)]
pub struct ChainCheck {
    pub valid: bool,
    /// The seq of the last receipt that verified, -1 if none did.
    pub last_seq: i64,
    pub message: String,
    /// How many receipts verified before the end or the first failure.
    /// Counted line by line, so it does not depend on the seq values.
    pub checked: u64,
}

pub struct ReceiptChain {
    chain_path: PathBuf,
    private_key: PrivateKey,
    public_key: PublicKey,
    seq: i64,
    prev_hash: String,
}

impl ReceiptChain {
    pub fn new(
        chain_path: PathBuf,
        private_key: PrivateKey,
        public_key: PublicKey,
    ) -> Result<Self, ReceiptError> {
        if let Some(parent) = chain_path.parent() {
            fs::create_dir_all(parent).map_err(|error| {
                ReceiptError::new(format!("Failed to create receipt dir: {error}"))
            })?;
        }

        let mut chain = Self {
            chain_path,
            private_key,
            public_key,
            seq: 0,
            prev_hash: sha256_hex(GENESIS_SEED.as_bytes()),
        };

        if chain.chain_path.exists() {
            chain.load_tail()?;
        }

        Ok(chain)
    }

    pub fn append(
        &mut self,
        tool_name: &str,
        tool_input: &Value,
        tool_output: Option<&Value>,
        state: &str,
        event: &str,
    ) -> Result<Receipt, ReceiptError> {
        let input_hash = sha256_hex(&canonical_json(tool_input)?);
        let output_hash = tool_output
            .map(canonical_json)
            .transpose()?
            .map(|bytes| sha256_hex(&bytes));

        let mut receipt = Receipt {
            id: uuid7().to_string(),
            seq: self.seq,
            timestamp: now_seconds(),
            tool_name: tool_name.to_string(),
            tool_input_hash: input_hash,
            tool_output_hash: output_hash,
            state: state.to_string(),
            prev_hash: self.prev_hash.clone(),
            event: event.to_string(),
            signature: String::new(),
        };

        receipt.signature = sign(&self.private_key, &receipt.canonical_bytes());
        let line = serde_json::to_string(&receipt)
            .map_err(|error| ReceiptError::new(format!("Failed to serialize receipt: {error}")))?
            + "\n";

        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.chain_path)
            .and_then(|mut file| std::io::Write::write_all(&mut file, line.as_bytes()))
            .map_err(|error| ReceiptError::new(format!("Failed to append receipt: {error}")))?;

        self.prev_hash = sha256_hex(&receipt.canonical_bytes());
        self.seq += 1;

        Ok(receipt)
    }

    pub fn verify_chain(&self) -> (bool, i64, String) {
        let check = self.check_chain();
        (check.valid, check.last_seq, check.message)
    }

    pub fn check_chain(&self) -> ChainCheck {
        let fail = |last_seq: i64, checked: u64, message: String| ChainCheck {
            valid: false,
            last_seq,
            message,
            checked,
        };
        if !self.chain_path.exists() {
            return ChainCheck {
                valid: true,
                last_seq: -1,
                message: "Empty chain".to_string(),
                checked: 0,
            };
        }

        let bytes = match fs::read(&self.chain_path) {
            Ok(bytes) => bytes,
            Err(error) => return fail(-1, 0, format!("Failed to read chain: {error}")),
        };

        let mut expected_prev = sha256_hex(GENESIS_SEED.as_bytes());
        let mut last_valid = -1;
        let mut checked = 0;

        for (line_num, line) in raw_lines(&bytes).enumerate() {
            let Ok(line) = std::str::from_utf8(line) else {
                return fail(
                    last_valid,
                    checked,
                    format!("Line {line_num}: invalid UTF-8"),
                );
            };
            let line = line.trim();
            if line.is_empty() {
                continue;
            }

            let receipt = match serde_json::from_str::<Receipt>(line) {
                Ok(receipt) => receipt,
                Err(error) => {
                    return fail(
                        last_valid,
                        checked,
                        format!("Line {line_num}: invalid JSON: {error}"),
                    );
                }
            };

            if receipt.prev_hash != expected_prev {
                return fail(
                    last_valid,
                    checked,
                    format!(
                        "Seq {}: hash chain broken. Expected prev_hash={}..., got {}...",
                        receipt.seq,
                        first_chars(&expected_prev, 16),
                        first_chars(&receipt.prev_hash, 16)
                    ),
                );
            }

            let canonical = receipt.canonical_bytes();
            if !verify(&self.public_key, &canonical, &receipt.signature) {
                return fail(
                    last_valid,
                    checked,
                    format!("Seq {}: invalid signature", receipt.seq),
                );
            }

            expected_prev = sha256_hex(&canonical);
            last_valid = receipt.seq;
            checked += 1;
        }

        ChainCheck {
            valid: true,
            last_seq: last_valid,
            message: "Chain valid".to_string(),
            checked,
        }
    }

    pub fn get_receipts(
        &self,
        tool_name: Option<&str>,
        state: Option<&str>,
        event: Option<&str>,
        limit: Option<usize>,
    ) -> Vec<Receipt> {
        let Ok(bytes) = fs::read(&self.chain_path) else {
            return Vec::new();
        };

        // A line that is not a receipt (cut off by a crash, damaged, not UTF-8)
        // is skipped; the others are still listed.
        let mut receipts = raw_lines(&bytes)
            .filter_map(|line| std::str::from_utf8(line).ok())
            .filter_map(|line| serde_json::from_str::<Receipt>(line.trim()).ok())
            .filter(|receipt| tool_name.is_none_or(|tool_name| receipt.tool_name == tool_name))
            .filter(|receipt| state.is_none_or(|state| receipt.state == state))
            .filter(|receipt| event.is_none_or(|event| receipt.event == event))
            .collect::<Vec<_>>();

        receipts.reverse();
        if let Some(limit) = limit {
            receipts.truncate(limit);
        }
        receipts
    }

    pub fn length(&self) -> i64 {
        self.seq
    }

    fn load_tail(&mut self) -> Result<(), ReceiptError> {
        let bytes = fs::read(&self.chain_path)
            .map_err(|error| ReceiptError::new(format!("Failed to read chain: {error}")))?;
        let Some(last_line) = raw_lines(&bytes)
            .rev()
            .find(|line| !String::from_utf8_lossy(line).trim().is_empty())
        else {
            return Ok(());
        };
        let last = serde_json::from_slice::<Receipt>(last_line)
            .map_err(|error| ReceiptError::new(format!("Failed to parse receipt tail: {error}")))?;

        self.seq = last.seq.checked_add(1).ok_or_else(|| {
            ReceiptError::new(format!(
                "Failed to parse receipt tail: seq {} leaves no room for another receipt",
                last.seq
            ))
        })?;
        self.prev_hash = sha256_hex(&last.canonical_bytes());
        Ok(())
    }
}

/// The file's lines as bytes, so one line that is not valid UTF-8 (a write cut
/// off inside a multi-byte character) does not make the whole file unreadable.
fn raw_lines(bytes: &[u8]) -> impl DoubleEndedIterator<Item = &[u8]> {
    bytes.split(|byte| *byte == b'\n')
}

/// The first `count` characters of `text`, as Python's `text[:count]` gives them.
/// Slicing by bytes would panic inside a multi-byte character.
fn first_chars(text: &str, count: usize) -> String {
    text.chars().take(count).collect()
}

fn canonical_json(value: &Value) -> Result<Vec<u8>, ReceiptError> {
    serde_json::to_vec(value).map_err(|error| {
        ReceiptError::new(format!("Failed to serialize JSON canonically: {error}"))
    })
}

fn now_seconds() -> f64 {
    let seconds = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0);
    (seconds * 1000.0).round() / 1000.0
}
