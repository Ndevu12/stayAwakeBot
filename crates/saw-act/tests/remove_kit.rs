//! A known worm's staging kit is removed and its facts recorded, and a folder that is not one stays.
#![cfg(unix)]

use std::collections::BTreeSet;
use std::fs;

use saw_act::remove_kit::{StagingKitTest, remove};
use saw_platform::host_denial::HostRights;
use saw_platform::sandbox::Isolated;
use saw_utils::data_value::Value;
use saw_utils::local_time::Now;

const NOW: Now = Now { utc_microseconds: 1_797_416_430_123_456, local_offset_seconds: 0 };

/// A kit is a `package.json` holding only `dependencies`.
struct OnlyDependencies;

impl StagingKitTest for OnlyDependencies {
    fn manifests(&self) -> Result<BTreeSet<String>, String> {
        Ok(BTreeSet::from(["package.json".to_string()]))
    }
    fn is_a_kit(&self, _manifest: &str, held: &Value) -> Result<bool, String> {
        Ok(held.as_map().is_some_and(|entries| entries.len() == 1) && held.get("dependencies").is_some())
    }
    fn holds_a_kit(&self, folder: &std::path::Path) -> Result<bool, String> {
        Ok(fs::read_to_string(folder.join("package.json")).is_ok_and(|text| text.contains("dependencies")))
    }
}

#[test]
fn a_kit_is_removed_and_its_facts_recorded() {
    let sandbox = Isolated::new("remove-kit").unwrap();
    let kit = sandbox.file("home/kit/package.json", br#"{"dependencies": {"axios": "1"}}"#).unwrap().parent().unwrap().to_path_buf();
    sandbox.file("home/kit/node_modules/axios/index.js", b"x").unwrap();
    let captured = sandbox.root().join("captured");
    let rights = HostRights::of_this_process(sandbox.sandbox().env());
    let done = remove(&kit, &captured, None, &NOW, &OnlyDependencies, &rights).unwrap();
    assert!(done.removed && done.left.is_none() && !done.mismatch);
    assert!(!kit.exists());
    let record = fs::read_to_string(captured.join("staging-kit-20261216T102030Z.json")).unwrap();
    let created = if cfg!(target_os = "macos") { "\n  \"created\": \"" } else { "\n  \"created\": null," };
    assert!(record.starts_with(&format!("{{\n  \"found_at\": \"2026-12-16T10:20:30.123456+00:00\",{created}")), "{record}");
}

#[test]
fn what_is_not_the_kit_is_left_as_it_was() {
    let sandbox = Isolated::new("remove-kit-not").unwrap();
    let kit = sandbox.file("home/kit/package.json", br#"{"dependencies": {}, "scripts": {}}"#).unwrap().parent().unwrap().to_path_buf();
    let captured = sandbox.root().join("captured");
    let done = remove(&kit, &captured, None, &NOW, &OnlyDependencies, &HostRights::of_this_process(sandbox.sandbox().env())).unwrap();
    assert_eq!((done.removed, done.left, done.mismatch), (false, None, false));
    assert!(kit.join("package.json").is_file() && !captured.exists());
}

#[test]
fn a_manifest_larger_than_detection_reads_is_not_taken_for_a_kit() {
    let sandbox = Isolated::new("remove-kit-large").unwrap();
    let mut manifest = br#"{"dependencies": {"axios": "1"}}"#.to_vec();
    manifest.resize(64 * 1024 + 1, b' ');
    let kit = sandbox.file("home/kit/package.json", &manifest).unwrap().parent().unwrap().to_path_buf();
    let done = remove(&kit, &sandbox.root().join("captured"), None, &NOW, &OnlyDependencies, &HostRights::of_this_process(sandbox.sandbox().env())).unwrap();
    assert_eq!((done.removed, done.left, done.mismatch), (false, None, false));
    assert!(kit.join("package.json").is_file());
}

#[test]
fn a_kit_whose_facts_cannot_be_recorded_is_left_and_the_reason_given() {
    let sandbox = Isolated::new("remove-kit-unrecorded").unwrap();
    let kit = sandbox.file("home/kit/package.json", br#"{"dependencies": {"axios": "1"}}"#).unwrap().parent().unwrap().to_path_buf();
    let captured = sandbox.file("captured", b"a file, not a folder").unwrap();
    let done = remove(&kit, &captured, None, &NOW, &OnlyDependencies, &HostRights::of_this_process(sandbox.sandbox().env())).unwrap();
    assert!(!done.removed && !done.mismatch);
    let left = done.left.expect("the kit is left");
    assert!(left.join("package.json").is_file());
    assert!(done.not_recorded.is_some_and(|reason| !reason.is_empty()));
}

#[test]
fn a_record_already_named_for_that_second_is_kept_and_the_next_name_taken() {
    let sandbox = Isolated::new("remove-kit-two-records").unwrap();
    let kit = sandbox.file("home/kit/package.json", br#"{"dependencies": {"axios": "1"}}"#).unwrap().parent().unwrap().to_path_buf();
    let earlier = sandbox.file("captured/staging-kit-20261216T102030Z.json", b"earlier").unwrap();
    let done = remove(&kit, earlier.parent().unwrap(), None, &NOW, &OnlyDependencies, &HostRights::of_this_process(sandbox.sandbox().env())).unwrap();
    assert!(done.removed && done.not_recorded.is_none());
    assert_eq!(fs::read(&earlier).unwrap(), b"earlier");
    assert!(fs::read_to_string(earlier.with_file_name("staging-kit-20261216T102030Z-2.json")).unwrap().contains("\"found_at\""));
}
