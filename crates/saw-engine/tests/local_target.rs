//! Tests for a local folder the matchers read: what it tells them about the scan, and where the
//! notes they leave go.

mod support {
    pub mod folder_readings;
}

use std::path::PathBuf;

use saw_detect::matchers::Target;
use saw_detect::matchers::git_exec_surface::ExecSurface;
use saw_detect::matchers::git_history::HistoryNote;
use saw_engine::examiner::folder::Folder;
use saw_engine::examiner::local::LocalTarget;
use saw_engine::planner::SettingsOf;
use saw_engine::policy::ScanOptions;
use saw_platform::sandbox::Isolated;
use support::folder_readings::{folder, options};

fn local(folder: Folder, options: &ScanOptions) -> LocalTarget<'static> {
    LocalTarget::new(folder, options, PathBuf::from("/nonexistent-home"), None)
}

#[test]
fn the_scan_switches_reach_the_matchers() {
    let isolated = Isolated::new("switches").unwrap();
    let mut switched = options(1000);
    switched.scan_build_outputs = true;
    switched.deep = true;
    switched.external_audit = true;
    let target = local(Folder::new(isolated.root().to_path_buf(), "folder".into(), None, &switched), &switched);
    assert!(target.scan_build_outputs() && target.deep_scan() && target.external_audit());
    assert!(!target.dependency_advisories() && !target.names_one_file());
    assert!(target.naming_one_file().names_one_file());
}

#[test]
fn each_history_note_goes_where_main_keeps_it() {
    let isolated = Isolated::new("history-notes").unwrap();
    let target = local(folder(isolated.root(), 1000), &options(1000));
    for _ in 0..2 {
        target.record_history_note(HistoryNote::NotKnownClean("merge abc not known clean".into()));
        target.record_coverage_note("one note".into());
    }
    target.record_history_note(HistoryNote::MergesLeftUnchecked("3 of 5 merge commits were not checked".into()));
    target.record_history_note(HistoryNote::ReplayUnavailable("no replay".into()));
    let notes = target.folder().gaps().coverage_notes();
    assert_eq!(notes, ["merge abc not known clean", "one note", "merge abc not known clean"]);
    assert_eq!(target.merges_left_unchecked(), ["3 of 5 merge commits were not checked"]);
    assert_eq!(target.replay_warnings(), ["no replay"]);
    assert!(target.folder().gaps().read_errors().is_empty());
}

#[test]
fn what_git_runs_is_given_only_for_a_whole_repository_read_in_full() {
    let isolated = Isolated::new("exec-view").unwrap();
    let root = isolated.root().to_path_buf();
    let whole = || folder(&root, 1000);
    assert!(local(whole(), &options(1000)).git_exec_surface().is_none());
    let surface = ExecSurface { work_tree: root.clone(), ..ExecSurface::default() };
    let given = local(whole(), &options(1000)).with_exec_surface(surface.clone());
    assert_eq!(given.git_exec_surface().map(|view| (view.max_file_bytes, view.surface.work_tree)), Some((1000, surface.work_tree.clone())));
    assert!(given.naming_one_file().git_exec_surface().is_none());
    let part = Folder::new(root.clone(), "folder".into(), Some("docs".into()), &options(1000));
    assert!(local(part, &options(1000)).with_exec_surface(surface).git_exec_surface().is_none());
}

#[test]
fn a_target_without_git_reads_no_history() {
    let isolated = Isolated::new("no-git").unwrap();
    let target = local(folder(isolated.root(), 1000), &options(1000));
    assert!(target.git_history().is_none());
}

#[test]
fn a_copy_takes_its_git_settings_from_the_repository_or_from_itself_as_planned() {
    let isolated = Isolated::new("settings-of").unwrap();
    let copy = isolated.folder("copy").unwrap();
    let repository = isolated.folder("repository").unwrap();
    let options = options(1000);
    let read = |settings_of| local(Folder::new(copy.clone(), "copy".into(), None, &options), &options).reading_history_of(repository.clone(), "main".into(), settings_of);
    assert_eq!(read(SettingsOf::TheRepository).git_folder(), repository.as_path());
    assert_eq!(read(SettingsOf::TheCopy).git_folder(), copy.as_path());
}
