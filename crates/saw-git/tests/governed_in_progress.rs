//! Tests for reading, recording and placing what a command left in progress, and for putting the
//! open folder back on a commit keeping uncommitted work.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use saw_git::governed::in_progress::forms::{id_in, only_picks, picks_in};
use saw_git::governed::in_progress::{MERGE, STAGED, Stopped, operation_files, operation_left, place, restore};
use saw_git::working_tree::changes_in_the_way::changes_in_the_way;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

mod support;

const ONE: &str = "1111111111111111111111111111111111111111";
const TWO: &str = "2222222222222222222222222222222222222222";

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn make(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[]).trim().to_string()
}

fn written(folder: &Path, files: &[(&str, &str)]) {
    for (name, data) in files {
        fs::create_dir_all(folder.join(name).parent().unwrap()).unwrap();
        fs::write(folder.join(name), data).unwrap();
    }
}

/// A folder on `main` at a second commit that adds b.txt over a first commit.
fn folder_with_two_commits(isolated: &Isolated, git: &Git) -> (PathBuf, String, String) {
    let repo = isolated.folder("repo").unwrap();
    make(git, &repo, &["init", "-q", "-b", "main"]);
    make(git, &repo, &["config", "user.email", "t@example.invalid"]);
    make(git, &repo, &["config", "user.name", "t"]);
    written(&repo, &[("a.txt", "one\n")]);
    make(git, &repo, &["add", "-A"]);
    make(git, &repo, &["commit", "-q", "-m", "first"]);
    let first = make(git, &repo, &["rev-parse", "HEAD"]);
    written(&repo, &[("b.txt", "two\n")]);
    make(git, &repo, &["add", "-A"]);
    make(git, &repo, &["commit", "-q", "-m", "second"]);
    let second = make(git, &repo, &["rev-parse", "HEAD"]);
    (repo, first, second)
}

#[test]
fn ids_and_picks_are_read_only_as_git_writes_them() {
    assert_eq!(id_in(format!("{ONE}\n").as_bytes()), ONE);
    assert_eq!(id_in(b"not an id\n"), "");
    let todo = format!("pick {ONE} first\n# a comment\n\npick {TWO} second\n");
    assert_eq!(picks_in(todo.as_bytes()), [ONE, TWO]);
    assert!(only_picks(todo.as_bytes()));
    assert!(!only_picks(format!("pick {ONE} first\nexec make\n").as_bytes()));
}

#[test]
fn the_operation_left_is_named_by_its_marker() {
    let isolated = Isolated::new("in-progress-marker").unwrap();
    let named = |files: &[(&str, &str)]| {
        let holding = isolated.folder(&format!("holding-{}", files.len() + files.first().map_or(0, |(name, _)| name.len()))).unwrap();
        written(&holding, files);
        operation_left(&holding)
    };
    assert_eq!(named(&[("MERGE_HEAD", "x")]), MERGE);
    assert_eq!(named(&[("MERGE_MSG", "x")]), STAGED);
    assert_eq!(named(&[("MERGE_HEAD", "x"), ("CHERRY_PICK_HEAD", "x")]), "");
    assert_eq!(named(&[("MERGE_HEAD", "x"), ("sequencer/todo", "x"), ("a", "")]), "");
}

#[test]
fn a_merges_files_are_read_only_in_their_form() {
    let isolated = Isolated::new("in-progress-files").unwrap();
    let holding = isolated.folder("holding").unwrap();
    written(&holding, &[("MERGE_HEAD", &format!("{TWO}\n")), ("MERGE_MSG", "Merge\n"), ("MERGE_MODE", ""), ("ORIG_HEAD", &format!("{ONE}\n"))]);
    let files = operation_files(&holding, MERGE, ONE).expect("the merge's files");
    assert_eq!(files.keys().collect::<Vec<_>>(), ["MERGE_HEAD", "MERGE_MODE", "MERGE_MSG", "ORIG_HEAD"]);
    written(&holding, &[("MERGE_MODE", "squash")]);
    assert!(operation_files(&holding, MERGE, ONE).is_none());
}

#[test]
fn a_stop_reads_back_from_its_record() {
    let stopped = Stopped {
        operation: MERGE.into(),
        incoming: TWO.into(),
        landed: ONE.into(),
        head: ONE.into(),
        stages: vec![("a.txt".into(), "100644".into(), ONE.into(), "2".into())],
        file_digests: vec![("MERGE_HEAD".into(), "00".into())],
        picks: Vec::new(),
        files: BTreeMap::from([("MERGE_HEAD".into(), b"x".to_vec())]),
    };
    let read = Stopped::from_record(&stopped.record()).expect("the record reads back");
    assert_eq!(read, stopped);
    assert_eq!(read.conflicts(), ["a.txt"]);
}

#[test]
fn placing_refuses_an_operation_under_way_and_takes_back_what_it_replaced() {
    let isolated = Isolated::new("in-progress-place").unwrap();
    let git_dir = isolated.folder("repo.git").unwrap();
    written(&git_dir, &[("MERGE_MSG", "earlier\n")]);
    let files = BTreeMap::from([("MERGE_HEAD".to_string(), format!("{TWO}\n").into_bytes()), ("MERGE_MSG".to_string(), b"Merge\n".to_vec()), ("rebase-merge/onto".to_string(), b"x".to_vec())]);
    let placed = place(&git_dir, &files).expect("placed");
    assert_eq!(fs::read(git_dir.join("MERGE_MSG")).unwrap(), b"Merge\n");
    assert!(place(&git_dir, &files).is_none(), "a merge is already under way");
    assert!(placed.take_back());
    assert_eq!(fs::read(git_dir.join("MERGE_MSG")).unwrap(), b"earlier\n");
    assert!(!git_dir.join("MERGE_HEAD").exists() && !git_dir.join("rebase-merge").exists());
}

#[test]
fn restore_moves_the_branch_back_keeping_uncommitted_work() {
    let isolated = Isolated::new("in-progress-restore").unwrap();
    let git = git_in(&isolated);
    let (repo, first, second) = folder_with_two_commits(&isolated, &git);
    written(&repo, &[("notes.txt", "mine\n")]);
    let scratch = isolated.sandbox().scratch();
    assert_eq!(restore(&git, scratch, &repo, TWO), Err("saw does not have the tree to put back"));
    assert_eq!(restore(&git, scratch, &repo, &first), Ok(()));
    assert_eq!(make(&git, &repo, &["rev-parse", "refs/heads/main"]), first);
    assert_eq!(fs::read_to_string(repo.join(".git/HEAD")).unwrap(), "ref: refs/heads/main\n");
    assert!(!repo.join("b.txt").exists());
    assert_eq!(fs::read_to_string(repo.join("notes.txt")).unwrap(), "mine\n");
    assert_ne!(first, second);
}

#[test]
fn an_operation_in_progress_is_in_the_way_of_every_move() {
    let isolated = Isolated::new("in-progress-in-the-way").unwrap();
    let git = git_in(&isolated);
    let (repo, first, _second) = folder_with_two_commits(&isolated, &git);
    let place = isolated.sandbox().scratch().new_dir("a repository to compare files in", None).unwrap().join("repo.git");
    let clear = changes_in_the_way(&git, &repo, &first, &place).expect("the checkout reads");
    assert!(clear.blocking.is_empty(), "{clear:?}");
    written(&repo, &[(".git/MERGE_HEAD", &format!("{first}\n"))]);
    let blocked = changes_in_the_way(&git, &repo, &first, &place).expect("the checkout reads");
    assert_eq!(blocked.blocking, [b"MERGE_HEAD".to_vec()]);
    assert_eq!(restore(&git, isolated.sandbox().scratch(), &repo, &first), Err("uncommitted work would be overwritten, so the folder was not changed"));
}
