//! Tests for saw's record of trees checked clean: a clean scan is held under its commit and policy,
//! only a clean judgement with every part read is recorded, the record is read afresh for each
//! change, an entry changes in place, a repository whose folder is gone is dropped, and a record
//! that cannot be read or kept says why.

#![cfg(unix)]

mod support {
    pub mod clean_trees_shelf;
}

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use saw_engine::ledger::clean_trees::{CleanKey, Remembered, SaveError, TreesRecord};
use saw_engine::ledger::record_file::{LoadProblem, UnreadableRecord};
use saw_model::finding::Confidence;
use saw_model::judgement::Outcome;
use saw_platform::sandbox::Isolated;
use support::clean_trees_shelf::{judged, judged_changes_since, judged_narrowed_to, Shelf};

/// Give the sandbox a shelf's records and repositories lie in. Takes the shelf. Returns it.
fn sandbox(shelf: &Shelf) -> &Isolated {
    &shelf.isolated
}

#[test]
fn a_clean_key_names_a_commit_git_names_under_a_named_policy() {
    let shelf = Shelf::new("keys", "cache");
    let commit = "a".repeat(40);
    let key = CleanKey::of(&commit, Some(&shelf.policy)).unwrap();
    assert_eq!(key.as_text(), format!("{commit}:{}", shelf.policy.as_text()));
    assert!(CleanKey::of(&"b".repeat(64), Some(&shelf.policy)).is_some());
    for refused in ["A".repeat(40), "a".repeat(39), "a".repeat(41), format!("{}:x", "a".repeat(38)), "g".repeat(40), String::new()] {
        assert_eq!(CleanKey::of(&refused, Some(&shelf.policy)), None, "{refused}");
    }
    assert_eq!(CleanKey::of(&commit, None), None);
}

fn written(done: &Remembered) -> bool {
    matches!(done.written, Ok(true))
}

fn clean(shelf: &Shelf, which: TreesRecord, root: &Path, key: &CleanKey) -> Remembered {
    shelf.remember_clean(which, root, key, &judged(&[], None))
}

#[test]
fn only_a_clean_judgement_with_every_part_read_is_recorded() {
    let shelf = Shelf::new("clean-only", "cache");
    let root = shelf.real("repository");
    let key = shelf.key('c');
    let refused = [
        judged(&["a.js: could not be read"], None),
        judged(&[], Some(Confidence::Heuristic)),
        judged(&[], Some(Confidence::Residue)),
        judged(&[], Some(Confidence::Confirmed)),
    ];
    for judgement in &refused {
        assert_ne!(judgement.outcome(), Outcome::Clean);
        let done = shelf.remember_clean(TreesRecord::ScanCache, &root, &key, judgement);
        assert!(done.problem.is_none() && matches!(done.written, Ok(false)), "{:?}", judgement.outcome());
        assert!(!shelf.scanned_clean(&root, &key));
    }
    assert!(written(&clean(&shelf, TreesRecord::ScanCache, &root, &key)));
    assert!(shelf.scanned_clean(&root, &key) && !shelf.scanned_clean(&root, &shelf.key('d')));
    let other = shelf.real("other");
    assert!(written(&clean(&shelf, TreesRecord::SettingsScans, &other, &key)));
    assert!(shelf.scanned_clean(&other, &key));
    assert!(written(&shelf.remember_not_clean(TreesRecord::ScanCache, &root)));
    assert!(!shelf.scanned_clean(&root, &key));
}

#[test]
fn a_clean_judgement_of_less_than_the_whole_tree_is_never_recorded() {
    let shelf = Shelf::new("narrowed", "cache");
    let root = shelf.real("repository");
    let key = shelf.key('e');
    for part in ["the folder src", "the file src/a.js"] {
        let narrowed = judged_narrowed_to(part);
        assert_eq!(narrowed.outcome(), Outcome::Clean);
        let done = shelf.remember_clean(TreesRecord::ScanCache, &root, &key, &narrowed);
        assert!(done.problem.is_none() && matches!(done.written, Ok(false)), "{part}");
        assert!(!shelf.scanned_clean(&root, &key));
    }
}

#[test]
fn the_changes_since_a_commit_are_recorded_only_over_that_commit_held_clean() {
    let shelf = Shelf::new("changes-since", "cache");
    let root = shelf.real("repository");
    let (earlier, later) = (shelf.key('a'), shelf.key('b'));
    let since = "a".repeat(40);
    let changes = judged_changes_since(&since);
    assert_eq!(changes.outcome(), Outcome::Clean);
    assert!(!changes.coverage().reads_the_whole_subject());
    let refused = shelf.remember_clean(TreesRecord::ScanCache, &root, &later, &changes);
    assert!(matches!(refused.written, Ok(false)) && !shelf.scanned_clean(&root, &later));
    assert!(written(&shelf.remember_clean(TreesRecord::ScanCache, &root, &shelf.key('c'), &judged(&[], None))));
    let over_another = shelf.remember_clean(TreesRecord::ScanCache, &root, &later, &changes);
    assert!(matches!(over_another.written, Ok(false)) && !shelf.scanned_clean(&root, &later));
    assert!(written(&clean(&shelf, TreesRecord::ScanCache, &root, &earlier)));
    assert!(written(&shelf.remember_clean(TreesRecord::ScanCache, &root, &later, &changes)));
    assert!(shelf.scanned_clean(&root, &later) && !shelf.scanned_clean(&root, &earlier));
}

#[test]
fn the_commit_recorded_clean_is_named_under_its_own_policy_only() {
    let shelf = Shelf::new("recorded-commit", "cache");
    let root = shelf.real("repository");
    assert_eq!(shelf.recorded_clean_commit(&root), None);
    assert!(written(&clean(&shelf, TreesRecord::SettingsScans, &root, &shelf.key('d'))));
    assert_eq!(shelf.recorded_clean_commit(&root), Some("d".repeat(40)));
    assert!(written(&shelf.remember_not_clean(TreesRecord::SettingsScans, &root)));
    assert_eq!(shelf.recorded_clean_commit(&root), None);
}

#[test]
fn each_change_reads_the_record_afresh_so_a_later_not_clean_is_never_written_over() {
    let shelf = Shelf::new("afresh", "cache");
    let (one, two) = (shelf.real("one"), shelf.real("two"));
    let key = shelf.key('a');
    assert!(written(&clean(&shelf, TreesRecord::ScanCache, &two, &key)));
    let read_by_a_slow_scan = shelf.load_with_problem(TreesRecord::ScanCache);
    assert!(written(&shelf.remember_not_clean(TreesRecord::ScanCache, &two)));
    assert!(written(&clean(&shelf, TreesRecord::ScanCache, &one, &key)));
    assert!(shelf.scanned_clean(&one, &key) && !shelf.scanned_clean(&two, &key));
    assert!(read_by_a_slow_scan.problem.is_none());
}

#[test]
fn a_change_keeps_each_entry_in_place_with_what_it_holds_and_drops_gone_folders() {
    let shelf = Shelf::new("in-place", "cache");
    let (kept, root, other) = (shelf.real("kept"), shelf.real("repository"), shelf.real("other"));
    let gone = sandbox(&shelf).root().join("gone");
    let seed = format!(
        r#"{{"{root}": "old", "{kept}": [5, {{"a": null}}], "not a folder": "x", "{gone}": "y", "\udcff": "z", "\ud800": "w"}}"#,
        root = root.display(),
        kept = kept.display(),
        gone = gone.display()
    );
    shelf.seed(TreesRecord::ScanCache, seed.as_bytes());
    let key = shelf.key('e');
    assert!(written(&clean(&shelf, TreesRecord::ScanCache, &root, &key)));
    let expected = format!(r#"{{"{}": "{}", "{}": [5, {{"a": null}}]}}"#, root.display(), key.as_text(), kept.display());
    assert_eq!(shelf.written(TreesRecord::ScanCache), expected);
    assert!(written(&shelf.remember_not_clean(TreesRecord::ScanCache, &other)));
    assert_eq!(shelf.written(TreesRecord::ScanCache), format!(r#"{}, "{}": ""}}"#, &expected[..expected.len() - 1], other.display()));
}

#[test]
fn a_record_that_cannot_be_read_answers_not_clean_says_why_and_is_written_over() {
    let cases: [(&[u8], UnreadableRecord); 3] =
        [(b"{not json", UnreadableRecord::NotJson), (b"[1, 2]", UnreadableRecord::NotAnObject), (b"{\"\xff\": \"x\"}", UnreadableRecord::NotText)];
    for (seed, why) in cases {
        let shelf = Shelf::new("unreadable", "cache");
        let (root, key) = (shelf.real("repository"), shelf.key('f'));
        shelf.seed(TreesRecord::ScanCache, seed);
        assert!(!shelf.scanned_clean(&root, &key));
        let done = clean(&shelf, TreesRecord::ScanCache, &root, &key);
        assert_eq!(done.problem, Some(LoadProblem::Unreadable(why)));
        assert!(written(&done) && shelf.scanned_clean(&root, &key));
    }
}

#[test]
fn the_settings_scans_are_for_the_user_alone_and_never_written_through_a_link() {
    let shelf = Shelf::new("settings", "cache");
    let root = shelf.real("repository");
    assert!(written(&clean(&shelf, TreesRecord::SettingsScans, &root, &shelf.key('a'))));
    let record = shelf.load_with_problem(TreesRecord::SettingsScans).record;
    assert_eq!(fs::metadata(record.path()).unwrap().permissions().mode() & 0o777, 0o600);
    let elsewhere = sandbox(&shelf).root().join("elsewhere.json");
    fs::write(&elsewhere, b"{}").unwrap();
    fs::remove_file(record.path()).unwrap();
    symlink(&elsewhere, record.path()).unwrap();
    let done = clean(&shelf, TreesRecord::SettingsScans, &root, &shelf.key('b'));
    assert!(matches!(done.written, Err(SaveError::NotWritten(_))));
    assert_eq!(fs::read(&elsewhere).unwrap(), b"{}");
}

#[test]
fn a_record_folder_inside_a_repository_keeps_nothing() {
    let shelf = Shelf::new("inside", "repo/cache");
    fs::create_dir_all(sandbox(&shelf).root().join("repo/.git")).unwrap();
    let (root, key) = (shelf.real("repository"), shelf.key('b'));
    let done = clean(&shelf, TreesRecord::ScanCache, &root, &key);
    assert!(matches!(done.problem, Some(LoadProblem::NotKept(_))));
    assert!(matches!(done.written, Err(SaveError::NotKept(_))));
    assert!(!shelf.load_with_problem(TreesRecord::ScanCache).record.path().exists());
    assert!(!shelf.scanned_clean(&root, &key));
}
