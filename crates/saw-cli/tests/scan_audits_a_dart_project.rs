//! Tests that `saw scan` audits the packages a Dart or Flutter project's `pubspec.lock` pins against
//! the advisory database.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::PathBuf;

use saw_platform::sandbox::Isolated;
use support::advisory_shelf::advisory_database_of;
use support::payload_repository::saw;

const ADVISORY: &str = "GHSA-0000-dart-0001";
const RECORD: &str = r#"{"id": "GHSA-0000-dart-0001", "summary": "a flaw", "affected": [{"ecosystem": "Pub", "name": "http", "versions": ["0.13.0"]}]}"#;

/// A Flutter project whose lockfile pins `http` at a version, beside a database that names 0.13.0.
fn project(name: &str, version: &str) -> (Isolated, PathBuf) {
    let sandbox = Isolated::new(name).unwrap();
    advisory_database_of(&sandbox, "pub", RECORD, (0, 1));
    let folder = fs::canonicalize(sandbox.root()).unwrap().join("app");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("pubspec.yaml"), "name: app\ndependencies:\n  http: ^0.13.0\n").unwrap();
    let lock = format!(
        "packages:\n  http:\n    dependency: \"direct main\"\n    description:\n      name: http\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"{version}\"\nsdks:\n  dart: \">=3.0.0 <4.0.0\"\n"
    );
    fs::write(folder.join("pubspec.lock"), lock).unwrap();
    (sandbox, folder)
}

fn report(name: &str, version: &str) -> String {
    let (sandbox, folder) = project(name, version);
    let done = saw(&sandbox, &folder, &["scan", ".", "--json"], None);
    String::from_utf8(done.stdout.clone()).unwrap_or_else(|_| panic!("{}", done.said()))
}

#[test]
fn a_package_the_lockfile_pins_at_a_version_an_advisory_names_is_reported() {
    let found = report("dart-pinned-bad", "0.13.0");
    assert!(found.contains(ADVISORY) && found.contains("pubspec.lock"), "{found}");
}

#[test]
fn a_package_pinned_at_a_version_no_advisory_names_is_not_reported() {
    let found = report("dart-pinned-good", "1.2.0");
    assert!(!found.contains(ADVISORY), "{found}");
}
