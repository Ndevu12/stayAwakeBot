//! Tests for judging the offline advisory database as `saw db status` does, and for naming its folder.

use std::collections::BTreeMap;
use std::fs;

use saw_engine::policy::advisory_cache::{CacheRequirements, advisory_cache_folder, advisory_cache_report};
use saw_model::advisory_cache::{CacheProblem, CacheReading};
use saw_platform::env::Environment;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;
use saw_utils::numbers::UnboundedInt;

const NOW: Now = Now { utc_microseconds: 1_765_292_400_000_000, local_offset_seconds: 0 };

fn manifest(schema: i64, filter: i64, generated_at: &str) -> String {
    format!(r#"{{"schema": {schema}, "filter": {filter}, "snapshot": "abc", "generated_at": "{generated_at}", "ecosystems": {{}}}}"#)
}

#[test]
fn a_missing_database_is_absent_and_exits_as_absent() {
    let isolated = Isolated::new("advisory-absent").unwrap();
    let report = advisory_cache_report(&isolated.root().join("none"), &NOW, CacheRequirements::default()).unwrap();
    assert!(matches!(report.reading, CacheReading::Absent { .. }));
    assert_eq!(report.exit_status(), 1);
}

#[test]
fn an_older_format_outranks_a_snapshot_and_an_age_the_operator_requires() {
    let isolated = Isolated::new("advisory-older").unwrap();
    let folder = isolated.folder("db").unwrap();
    fs::write(folder.join("manifest.json"), manifest(1, 1, "not a date")).unwrap();
    let most = UnboundedInt::from_i64(3);
    let report = advisory_cache_report(&folder, &NOW, CacheRequirements { snapshot: Some("other"), most_days: Some(&most) }).unwrap();
    assert_eq!(
        report.problems,
        vec![
            CacheProblem::OlderFormat { schema: "1".into() },
            CacheProblem::SnapshotDiffers { snapshot: "abc".into(), required: "other".into() },
            CacheProblem::AgeUnknown,
        ]
    );
    assert_eq!(report.exit_status(), 2);
}

#[test]
fn a_stale_database_exits_as_not_what_the_operator_requires() {
    let isolated = Isolated::new("advisory-stale").unwrap();
    let folder = isolated.folder("db").unwrap();
    fs::write(folder.join("manifest.json"), manifest(2, 1, "2025-01-01T00:00:00+00:00")).unwrap();
    let most = UnboundedInt::from_i64(30);
    let report = advisory_cache_report(&folder, &NOW, CacheRequirements { snapshot: Some("abc"), most_days: Some(&most) }).unwrap();
    assert!(matches!(report.problems.as_slice(), [CacheProblem::TooOld { most_days, .. }] if most_days == "30"));
    assert_eq!(report.exit_status(), 3);
}

#[test]
#[cfg(unix)]
fn the_folder_is_the_named_one_or_saws_own() {
    let environment = Environment::from_variables(BTreeMap::from([("HOME".to_string(), "/home/someone".to_string())]));
    assert_eq!(advisory_cache_folder(&environment, Some("./db")), std::path::PathBuf::from("./db"));
    assert_eq!(advisory_cache_folder(&environment, Some("")), std::path::PathBuf::from("/home/someone/.cache/saw/advisories"));
}
