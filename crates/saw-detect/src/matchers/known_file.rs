//! Matches files that are, byte for byte, a payload file seen in a real compromise.

use sha2::{Digest, Sha256};

use saw_utils::data_value::Value;
use saw_utils::encodings::hex::lower_hex;

use crate::matchers::{MatchedFinding, Matcher, MatcherError, Target, finding_of};
use crate::signatures::Signature;

/// The matcher of files known by their length and SHA-256 digest.
pub struct KnownFileMatcher;

/// A known file: its length in bytes and the lowercase hex SHA-256 of its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownFile {
    pub size: usize,
    pub sha256: String,
}

impl Matcher for KnownFileMatcher {
    fn handles(&self) -> &'static str {
        "known-file"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let known: Vec<(&Signature, Vec<KnownFile>)> = signatures.iter().map(|signature| (signature, known_files(signature))).collect();
        let Some(longest) = known.iter().flat_map(|(_, files)| files.iter().map(|file| file.size)).max() else { return Ok(Vec::new()) };
        let mut findings = Vec::new();
        for path in target.files() {
            let Some(bytes) = target.read_bytes(&path, Some(longest + 1)) else { continue };
            if !known.iter().any(|(_, files)| files.iter().any(|file| file.size == bytes.len())) {
                continue;
            }
            let digest = lower_hex(&Sha256::digest(&bytes));
            for (signature, files) in &known {
                if files.iter().any(|file| file.size == bytes.len() && file.sha256 == digest) {
                    findings.push(MatchedFinding { finding: finding_of(signature, &path), matched_text: None });
                }
            }
        }
        Ok(findings)
    }
}

/// Give the known files a signature lists under `files`, each a map of `size` and `sha256`.
pub fn known_files(signature: &Signature) -> Vec<KnownFile> {
    let Some(entries) = signature.get("files").and_then(Value::as_list) else { return Vec::new() };
    entries.iter().filter_map(|entry| known_file(&entry)).collect()
}

/// Give the known file one `files` entry names, None for an entry without both fields.
fn known_file(entry: &Value) -> Option<KnownFile> {
    let fields = entry.as_map()?;
    let field = |name: &str| fields.iter().find(|(key, _)| key.as_text() == Some(name)).map(|(_, value)| value);
    let size = match field("size")? {
        Value::Integer(size) => usize::try_from(size).ok()?,
        _ => return None,
    };
    let sha256 = field("sha256")?.as_text()?.to_ascii_lowercase();
    Some(KnownFile { size, sha256 })
}
