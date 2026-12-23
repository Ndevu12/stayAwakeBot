//! Tests that `saw scan` names a lockfile whose text does not parse.

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use saw_platform::sandbox::Isolated;

use support::payload_repository::{repository, saw};

const LISTED: &str = r#"{"lockfileVersion": 3, "packages": {"node_modules/left-pad": {"version": "1.3.0"}}}"#;

/// Keep an advisory database with one known-bad npm package where saw reads it.
fn advisory_database(sandbox: &Isolated) {
    let folder = sandbox.sandbox().stores().advisories();
    let record = r#"{"id": "MAL-1", "malicious": true, "affected": [{"ecosystem": "npm", "name": "known-bad", "versions": ["1.0.0"]}]}"#;
    let records = format!("{record}\n");
    let digest: String = Sha256::digest(records.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect();
    fs::create_dir_all(folder.join("records")).unwrap();
    fs::write(folder.join("records/npm.jsonl"), records).unwrap();
    let manifest = json!({"schema": 2, "generated_at": "2099-01-01T00:00:00+00:00", "ecosystems": {"npm": {"sha256": digest, "malicious": 1, "vulnerabilities": 0}}});
    fs::write(folder.join("manifest.json"), manifest.to_string()).unwrap();
}

/// Make an npm project with a package installed and this lockfile.
fn project(sandbox: &Isolated, lockfile: &str, text: &str) -> PathBuf {
    let folder = repository(sandbox);
    fs::write(folder.join("package.json"), r#"{"name": "app", "version": "1.0.0"}"#).unwrap();
    fs::create_dir_all(folder.join("node_modules/left-pad")).unwrap();
    fs::write(folder.join("node_modules/left-pad/package.json"), r#"{"name": "left-pad", "version": "1.3.0"}"#).unwrap();
    fs::write(folder.join(lockfile), text).unwrap();
    folder
}

/// Scan a folder and give what its report says of lockfiles.
fn said_of_lockfiles(sandbox: &Isolated, folder: &Path) -> Vec<String> {
    let done = saw(sandbox, folder, &["scan", ".", "--json"], None);
    let document: Value = serde_json::from_slice(&done.stdout).unwrap_or_else(|_| panic!("{}", done.said()));
    let notes = document["results"][0]["notes"].as_array().unwrap();
    notes.iter().map(|note| note.as_str().unwrap().to_string()).filter(|note| note.contains("lockfile")).collect()
}

fn note(lockfile: &str) -> String {
    format!("The lockfile {lockfile} cannot be read. Create it again with your package manager, then scan again to check the packages it lists.")
}

#[test]
fn a_lockfile_that_does_not_parse_is_named_once_with_and_without_a_database() {
    for (lockfile, text) in [("package-lock.json", "{\"lockfileVersion\": 3, \"packages\": {"), ("pnpm-lock.yaml", "packages: [")] {
        let sandbox = Isolated::new("scan-unread-lockfile").unwrap();
        let folder = project(&sandbox, lockfile, text);
        assert_eq!(said_of_lockfiles(&sandbox, &folder), [note(lockfile)]);
        advisory_database(&sandbox);
        assert_eq!(said_of_lockfiles(&sandbox, &folder), [note(lockfile)]);
    }
}

#[test]
fn a_lockfile_that_parses_gets_no_note() {
    let sandbox = Isolated::new("scan-read-lockfile").unwrap();
    let folder = project(&sandbox, "package-lock.json", LISTED);
    advisory_database(&sandbox);
    assert!(said_of_lockfiles(&sandbox, &folder).is_empty());
}

#[test]
fn many_lockfiles_that_do_not_parse_are_counted_after_the_first_few() {
    let sandbox = Isolated::new("scan-unread-lockfiles").unwrap();
    let folder = project(&sandbox, "package-lock.json", LISTED);
    advisory_database(&sandbox);
    for place in 1..=7 {
        fs::create_dir_all(folder.join(format!("app-{place}"))).unwrap();
        fs::write(folder.join(format!("app-{place}/package-lock.json")), "<<<<<<< ours\n").unwrap();
    }
    let mut expected: Vec<String> = (1..=5).map(|place| note(&format!("app-{place}/package-lock.json"))).collect();
    expected.push("2 more lockfile(s) cannot be read. Create them again too, then scan again.".into());
    assert_eq!(said_of_lockfiles(&sandbox, &folder), expected);
}
