//! An advisory database kept where a sandbox's saw reads it.

use std::fs;

use saw_platform::sandbox::Isolated;
use serde_json::json;
use sha2::{Digest, Sha256};

/// Keep an advisory database with one known-bad npm package where saw reads it.
pub fn advisory_database(sandbox: &Isolated) {
    let folder = sandbox.sandbox().stores().advisories();
    let record = r#"{"id": "MAL-1", "malicious": true, "affected": [{"ecosystem": "npm", "name": "known-bad", "versions": ["1.0.0"]}]}"#;
    let records = format!("{record}\n");
    let digest: String = Sha256::digest(records.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect();
    fs::create_dir_all(folder.join("records")).unwrap();
    fs::write(folder.join("records/npm.jsonl"), records).unwrap();
    let manifest = json!({"schema": 2, "generated_at": "2099-01-01T00:00:00+00:00", "ecosystems": {"npm": {"sha256": digest, "malicious": 1, "vulnerabilities": 0}}});
    fs::write(folder.join("manifest.json"), manifest.to_string()).unwrap();
}
