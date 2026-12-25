//! Tests for what a scan reads: content git tracks wherever it sits, never ignored untracked output,
//! and the folder names alone, with a note, where git gives no answer or the config names them.

#![cfg(unix)]

#[allow(dead_code)]
mod support {
    pub mod clean_trees_shelf;
    pub mod judged_scans;
    pub mod real_repositories;
}

use std::fs;
use std::path::PathBuf;

use saw_engine::judge::Judgement;
use saw_engine::ledger::clean_trees::TreesRecord;
use saw_engine::planner::{PlannedTarget, TargetKind};
use saw_engine::policy::Switches;
use saw_model::judgement::{GapKind, Outcome};
use saw_platform::sandbox::Isolated;
use support::clean_trees_shelf::Shelf;
use support::judged_scans::{judged_under, loader_line, repository, scanned, scanned_with};
use support::real_repositories::{committed, git};

const LEFT_OUT_NOTE: &str = "Folders the `exclude_dirs` setting leaves out were not scanned.";

/// Scan a fix's copy of a repository with a payload in this folder.
fn copy_scanned(name: &str, folder: &str, config: &str) -> Judgement {
    let isolated = Isolated::new(name).unwrap();
    let repo = repository(&isolated);
    let copy = isolated.folder("copy").unwrap();
    fs::create_dir_all(copy.join(folder)).unwrap();
    fs::write(copy.join(folder).join("index.js"), loader_line()).unwrap();
    judged_under(&isolated, config, Switches::default(), &|_| PlannedTarget::fix_copy(copy.clone(), repo.clone(), "main".into()))
}

fn notes(judged: &Judgement) -> Vec<String> {
    judged.notes().iter().map(|note| note.with_surrogates_replaced()).collect()
}

#[test]
fn a_payload_git_tracks_under_dist_is_found_by_a_whole_reading() {
    let isolated = Isolated::new("tracked-dist").unwrap();
    let repo = repository(&isolated);
    committed(&isolated, &repo, &[("dist/index.js", &loader_line())], "bundle");
    assert_eq!(scanned(&isolated, &repo).outcome(), Outcome::Infected);
}

#[test]
fn a_payload_git_tracks_in_node_modules_is_found() {
    let isolated = Isolated::new("tracked-modules").unwrap();
    let repo = repository(&isolated);
    fs::create_dir_all(repo.join("node_modules/kit")).unwrap();
    committed(&isolated, &repo, &[("node_modules/kit/index.js", &loader_line())], "vendored");
    assert_eq!(scanned(&isolated, &repo).outcome(), Outcome::Infected);
}

#[test]
fn a_payload_a_later_commit_brings_under_dist_is_found_in_the_changes_since() {
    let isolated = Isolated::new("changes-dist").unwrap();
    let repo = repository(&isolated);
    let first = git(&isolated, &repo, &["rev-parse", "HEAD"]);
    committed(&isolated, &repo, &[("dist/index.js", &loader_line())], "bundle");
    let judged = scanned_with(&isolated, &repo, "{}\n", Switches::default(), Some((&first, &["dist/index.js"])));
    assert_eq!(judged.outcome(), Outcome::Infected);
}

#[test]
fn a_file_added_to_a_whole_reading_is_read_in_a_folder_the_config_leaves_out() {
    let isolated = Isolated::new("added-dist").unwrap();
    let repo = repository(&isolated);
    committed(&isolated, &repo, &[("dist/index.js", &loader_line()), ("dist/kept.js", "module.exports = 1;\n")], "bundle");
    let config = "settings:\n  exclude_dirs: ['.git', 'dist']\n";
    let added = |files: &[&str]| judged_under(&isolated, config, Switches::default(), &|_| PlannedTarget::whole(repo.clone(), TargetKind::Repository).also_reading(files.iter().map(PathBuf::from).collect()));
    assert_ne!(added(&[]).outcome(), Outcome::Infected);
    assert_ne!(added(&["dist/kept.js", "dist", "dist/removed.js"]).outcome(), Outcome::Infected);
    let judged = added(&["dist/index.js"]);
    assert_eq!(judged.outcome(), Outcome::Infected);
    assert_eq!(judged.coverage().left_out, ["dist"], "the rest of the folder stays left out");
}

#[test]
fn a_payload_history_holds_under_dist_is_found_by_the_history_reading() {
    let isolated = Isolated::new("history-dist").unwrap();
    let repo = repository(&isolated);
    committed(&isolated, &repo, &[("dist/index.js", &loader_line())], "bundle");
    committed(&isolated, &repo, &[("dist/index.js", "module.exports = 2;\n")], "rebuilt");
    let judged = scanned_with(&isolated, &repo, "{}\n", Switches { history: true, ..Switches::default() }, None);
    assert_eq!(judged.outcome(), Outcome::Infected, "{:?}", notes(&judged));
}

#[test]
fn ignored_untracked_output_is_not_read_and_needs_no_note() {
    let isolated = Isolated::new("ignored-dist").unwrap();
    let repo = repository(&isolated);
    committed(&isolated, &repo, &[(".gitignore", "dist/\n")], "ignore");
    fs::write(repo.join("dist/index.js"), loader_line()).unwrap();
    let judged = scanned(&isolated, &repo);
    assert_eq!(judged.outcome(), Outcome::Clean);
    assert!(!notes(&judged).iter().any(|note| note == LEFT_OUT_NOTE), "{:?}", notes(&judged));
    assert!(judged.coverage().left_out.is_empty());
}

#[test]
fn untracked_output_git_does_not_ignore_is_read() {
    let isolated = Isolated::new("untracked-dist").unwrap();
    let repo = repository(&isolated);
    fs::write(repo.join("dist/index.js"), loader_line()).unwrap();
    assert_eq!(scanned(&isolated, &repo).outcome(), Outcome::Infected);
}

#[test]
fn a_repository_whose_index_git_cannot_read_is_never_clean_over_a_folder_left_out() {
    let isolated = Isolated::new("unread-index").unwrap();
    let repo = repository(&isolated);
    fs::create_dir_all(repo.join("lib/node_modules/kit")).unwrap();
    committed(&isolated, &repo, &[("lib/node_modules/kit/index.js", &loader_line())], "vendored");
    fs::write(repo.join(".git/index"), "not an index").unwrap();
    let judged = scanned(&isolated, &repo);
    assert_eq!(judged.outcome(), Outcome::NotVerified, "{:?}", notes(&judged));
    let unread = judged.coverage().gaps.iter().filter(|gap| gap.kind == GapKind::Unreadable).map(|gap| gap.detail.clone()).collect::<Vec<_>>();
    assert!(unread.iter().any(|detail| detail.contains("lib/node_modules")), "{unread:?}");
}

#[test]
fn a_folder_git_gives_no_answer_about_leaves_dist_out_and_says_so() {
    let isolated = Isolated::new("plain-dist").unwrap();
    let folder = isolated.folder("plain").unwrap();
    fs::create_dir_all(folder.join("dist")).unwrap();
    fs::write(folder.join("index.js"), "module.exports = 1;\n").unwrap();
    fs::write(folder.join("dist/index.js"), loader_line()).unwrap();
    let judged = scanned(&isolated, &folder);
    assert_eq!(judged.outcome(), Outcome::Clean);
    assert!(notes(&judged).iter().any(|note| note == LEFT_OUT_NOTE), "{:?}", notes(&judged));
    assert_eq!(judged.coverage().left_out, vec!["dist".to_string()]);
}

#[test]
fn a_payload_in_a_copy_of_a_commit_is_found_wherever_it_sits() {
    for (count, folder) in ["dist", "build/js", "node_modules/kit", "web/dist"].iter().enumerate() {
        let judged = copy_scanned(&format!("copy-of-a-commit-{count}"), folder, "{}\n");
        assert_eq!(judged.outcome(), Outcome::Infected, "{folder}");
    }
}

#[test]
fn a_config_that_leaves_a_folder_out_of_a_copy_of_a_commit_says_so() {
    let judged = copy_scanned("copy-config-dist", "dist", "settings:\n  exclude_dirs: [dist]\n");
    assert_eq!(judged.outcome(), Outcome::Clean);
    assert!(notes(&judged).iter().any(|note| note == LEFT_OUT_NOTE), "{:?}", notes(&judged));
}

#[test]
fn a_config_that_leaves_out_tracked_content_says_so_and_is_not_recorded_clean() {
    let shelf = Shelf::new("config-dist", "cache");
    let repo = repository(&shelf.isolated);
    committed(&shelf.isolated, &repo, &[("dist/index.js", "module.exports = 2;\n")], "bundle");
    let judged = scanned_with(&shelf.isolated, &repo, "settings:\n  exclude_dirs: [dist]\n", Switches::default(), None);
    assert_eq!(judged.outcome(), Outcome::Clean);
    assert!(notes(&judged).iter().any(|note| note == LEFT_OUT_NOTE), "{:?}", notes(&judged));
    assert!(!judged.coverage().reads_the_whole_subject());
    let done = shelf.remember_clean(TreesRecord::ScanCache, &repo, &shelf.key('c'), &judged);
    assert!(matches!(done.written, Ok(false)), "{:?}", done.written);
}

#[test]
fn a_repository_read_in_full_is_recorded_clean_with_no_note() {
    let shelf = Shelf::new("tracked-clean", "cache");
    let isolated: &Isolated = &shelf.isolated;
    let repo = repository(isolated);
    fs::create_dir_all(repo.join("node_modules/kit")).unwrap();
    fs::write(repo.join("node_modules/kit/index.js"), "module.exports = 3;\n").unwrap();
    committed(isolated, &repo, &[(".gitignore", "node_modules/\n"), ("dist/index.js", "module.exports = 2;\n")], "bundle");
    let judged = scanned(isolated, &repo);
    assert_eq!(judged.outcome(), Outcome::Clean);
    assert!(!notes(&judged).iter().any(|note| note == LEFT_OUT_NOTE), "{:?}", notes(&judged));
    let done = shelf.remember_clean(TreesRecord::ScanCache, &repo, &shelf.key('c'), &judged);
    assert!(matches!(done.written, Ok(true)), "{:?}", done.written);
}
