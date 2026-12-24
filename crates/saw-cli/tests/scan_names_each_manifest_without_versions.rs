//! Tests that `saw scan` names each manifest that gives no exact versions, whatever else the repository holds.

mod support;

use std::fs;

use serde_json::Value;

use saw_platform::sandbox::Isolated;

use support::advisory_shelf::advisory_database;
use support::payload_repository::{repository, saw};

const RANGE: &str = r#"{"dependencies": {"left-pad": "^1.3.0"}}"#;
const LOCK: &str = r#"{"lockfileVersion": 3, "packages": {"node_modules/left-pad": {"version": "1.3.0"}}}"#;

/// Scan a repository with these files and give what its report says of exact versions and lockfiles.
fn said_of(files: &[(String, &str)]) -> Vec<String> {
    let sandbox = Isolated::new("scan-manifests").unwrap();
    let folder = repository(&sandbox);
    advisory_database(&sandbox);
    for (path, text) in files {
        let path = folder.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let done = saw(&sandbox, &folder, &["scan", ".", "--json"], None);
    let document: Value = serde_json::from_slice(&done.stdout).unwrap_or_else(|_| panic!("{}", done.said()));
    let notes = document["results"][0]["notes"].as_array().unwrap();
    notes.iter().map(|note| note.as_str().unwrap().to_string()).filter(|note| note.contains("exact version") || note.contains("lockfile")).collect()
}

fn note(manifest: &str) -> String {
    format!("{manifest} does not give the exact version of every npm dependency. Commit a lockfile so saw can audit them.")
}

#[test]
fn a_manifest_without_a_lockfile_is_named_also_beside_one_that_has_one() {
    assert_eq!(said_of(&[("package.json".into(), RANGE)]), [note("package.json")]);
    let beside = [("app/package.json".into(), RANGE), ("web/package.json".into(), RANGE), ("web/package-lock.json".into(), LOCK)];
    assert_eq!(said_of(&beside), [note("app/package.json")]);
    assert!(said_of(&beside[1..]).is_empty());
}

#[test]
fn a_requirements_file_with_a_range_is_named() {
    let named = "requirements.txt does not give the exact version of every Python dependency. Pin each one with == so saw can audit them.";
    assert_eq!(said_of(&[("requirements.txt".into(), "django>=2.0,<2.1\n")]), [named]);
}

#[test]
fn a_manifest_of_another_format_is_named_with_its_project() {
    let named = "Gemfile belongs to a Ruby project. If it declares dependencies, commit a lockfile so saw can audit them.";
    assert_eq!(said_of(&[("Gemfile".into(), "source 'x'\n")]), [named]);
}

#[test]
fn many_manifests_are_counted_after_the_first_ones() {
    let files: Vec<(String, &str)> = (10..33).map(|place| (format!("app-{place}/package.json"), RANGE)).collect();
    let said = said_of(&files);
    assert_eq!((said.len(), said[0].as_str()), (21, note("app-10/package.json").as_str()));
    assert_eq!(said[20], "3 more manifest(s) do not give exact versions either. Commit a lockfile for each too.");
}
