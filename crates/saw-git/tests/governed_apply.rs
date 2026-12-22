//! Tests for writing a checked update into the operator's folder: it lands whole, and a changed
//! folder or a held index lock stops it with nothing changed.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use saw_git::governed::apply::{ABSENT, CHANGED_SINCE, NOT_WRITTEN, Written, state_of, write};
use saw_git::governed::written::hex_sha256;
use saw_git::working_tree::index_lock::IndexLock;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

mod support;

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn make(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[]).trim().to_string()
}

/// A folder on `main` at a first commit, and a second commit on `next` that adds b.txt.
fn folder_and_update(isolated: &Isolated, git: &Git) -> (PathBuf, String, String) {
    let repo = isolated.folder("repo").unwrap();
    make(git, &repo, &["init", "-q", "-b", "main"]);
    make(git, &repo, &["config", "user.email", "t@example.invalid"]);
    make(git, &repo, &["config", "user.name", "t"]);
    fs::write(repo.join("a.txt"), "one\n").unwrap();
    make(git, &repo, &["add", "-A"]);
    make(git, &repo, &["commit", "-q", "-m", "first"]);
    let first = make(git, &repo, &["rev-parse", "HEAD"]);
    make(git, &repo, &["checkout", "-q", "-b", "next"]);
    fs::write(repo.join("b.txt"), "two\n").unwrap();
    make(git, &repo, &["add", "-A"]);
    make(git, &repo, &["commit", "-q", "-m", "second"]);
    let second = make(git, &repo, &["rev-parse", "HEAD"]);
    make(git, &repo, &["checkout", "-q", "main"]);
    (repo, first, second)
}

/// The update as its check recorded it, the folder's own repository standing in for the holding one.
fn update(repo: &Path, git: &Git, first: &str, second: &str) -> Written {
    saw_git::own(&repo.join(".git"));
    let blob = make(git, repo, &["rev-parse", &format!("{second}:b.txt")]);
    Written {
        top: repo.to_path_buf(),
        git_dir: repo.join(".git"),
        holding: repo.join(".git"),
        files_after: second.into(),
        files: vec![("b.txt".into(), "100644".into(), blob.clone())],
        before: BTreeMap::from([("b.txt".into(), ABSENT.into())]),
        digests: BTreeMap::from([("b.txt".into(), hex_sha256(b"two\n"))]),
        index: vec![("b.txt".into(), Vec::new(), vec![(b"100644".to_vec(), blob.into_bytes(), b"0".to_vec())])],
        refs: vec![("refs/heads/main".into(), second.into(), first.into())],
        head_before: "ref: refs/heads/main\n".into(),
        head_after: "ref: refs/heads/main\n".into(),
        base: first.into(),
        ..Written::default()
    }
}

#[test]
fn the_files_the_index_and_the_refs_land_together() {
    let isolated = Isolated::new("governed-apply").unwrap();
    let git = git_in(&isolated);
    let (repo, first, second) = folder_and_update(&isolated, &git);
    let written = update(&repo, &git, &first, &second);
    assert_eq!(write(&git, isolated.sandbox().scratch(), &written), Ok(()));
    assert_eq!(fs::read_to_string(repo.join("b.txt")).unwrap(), "two\n");
    assert_eq!(make(&git, &repo, &["rev-parse", "refs/heads/main"]), second);
    assert!(make(&git, &repo, &["ls-files", "-s"]).contains("\tb.txt"));
    assert!(!repo.join(".git").join("index.lock").exists());
}

#[test]
fn a_folder_that_changed_since_the_check_is_refused_unchanged() {
    let isolated = Isolated::new("governed-apply").unwrap();
    let git = git_in(&isolated);
    let (repo, first, second) = folder_and_update(&isolated, &git);
    fs::write(repo.join("b.txt"), "mine\n").unwrap();
    let written = update(&repo, &git, &first, &second);
    assert_eq!(write(&git, isolated.sandbox().scratch(), &written), Err(CHANGED_SINCE.to_string()));
    assert_eq!(fs::read_to_string(repo.join("b.txt")).unwrap(), "mine\n");
    assert_eq!(make(&git, &repo, &["rev-parse", "refs/heads/main"]), first);
}

#[test]
fn an_index_lock_someone_holds_stops_the_write_with_nothing_changed() {
    let isolated = Isolated::new("governed-apply").unwrap();
    let git = git_in(&isolated);
    let (repo, first, second) = folder_and_update(&isolated, &git);
    fs::write(repo.join(".git").join("index.lock"), "").unwrap();
    assert!(IndexLock::take(isolated.sandbox().scratch(), &repo.join(".git")).is_none());
    let written = update(&repo, &git, &first, &second);
    assert_eq!(write(&git, isolated.sandbox().scratch(), &written), Err(NOT_WRITTEN.to_string()));
    assert_eq!(state_of(&repo.join("b.txt")), ABSENT);
    assert_eq!(make(&git, &repo, &["rev-parse", "refs/heads/main"]), first);
    assert!(repo.join(".git").join("index.lock").exists());
}

/// Set a filter on a.txt that runs a program noting it ran, under the setting key given, and make
/// a.txt's index entry one git checks again when it writes the index. Gives the note's path.
fn a_filter_git_checks_again(isolated: &Isolated, git: &Git, repo: &Path, key: &str) -> PathBuf {
    let marker = isolated.folder("ran").unwrap().join("filter");
    let program = isolated.folder("programs").unwrap().join("filter.sh");
    fs::write(&program, format!("#!/bin/sh\necho ran >> '{}'\ncat\n", marker.display())).unwrap();
    fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    make(git, repo, &["config", &format!("filter.kept-out.{key}"), &program.display().to_string()]);
    fs::write(repo.join(".gitattributes"), "a.txt filter=kept-out\n").unwrap();
    let a_time = fs::metadata(repo.join("a.txt")).unwrap().modified().unwrap();
    fs::File::options().write(true).open(repo.join(".git/index")).unwrap().set_modified(a_time).unwrap();
    marker
}

#[test]
fn writing_the_index_starts_no_filter_the_folders_settings_name() {
    for key in ["clean", "process"] {
        let isolated = Isolated::new("governed-apply-no-filter").unwrap();
        let git = git_in(&isolated);
        let (repo, first, second) = folder_and_update(&isolated, &git);
        let marker = a_filter_git_checks_again(&isolated, &git, &repo, key);
        let written = update(&repo, &git, &first, &second);
        assert_eq!(write(&git, isolated.sandbox().scratch(), &written), Ok(()), "{key}");
        assert!(!marker.exists(), "writing the index started the folder's {key} filter");
    }
}
