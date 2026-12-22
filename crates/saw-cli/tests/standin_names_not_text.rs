#![cfg(target_os = "linux")]
//! A repository or branch whose name is not text is read by git's own bytes, never mistaken for a
//! sibling whose name differs only in that byte.

mod support;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::kept::Home;

/// Give the name `caf\xe9`, which is not text, and `caf\u{FFFD}`, its lossy reading.
fn names() -> (OsString, OsString) {
    (OsString::from_vec(b"caf\xe9".to_vec()), OsString::from("caf\u{FFFD}"))
}

/// Make a repository named `caf\xe9` beside one named `caf\u{FFFD}`.
fn side_by_side(home: &Home) -> (PathBuf, PathBuf) {
    let (not_text, as_text) = names();
    let parent = home.dir.join("x");
    (home.repository_at(&parent.join(not_text)), home.repository_at(&parent.join(as_text)))
}

/// Add a branch `up` one commit ahead, holding a file `b`, and go back to the first branch.
fn a_branch_ahead(home: &Home, repo: &Path) {
    home.real(repo, &["switch", "-q", "-c", "up"]);
    fs::write(repo.join("b"), "b\n").unwrap();
    home.real(repo, &["add", "b"]);
    home.real(repo, &["commit", "-q", "-m", "second"]);
    home.real(repo, &["switch", "-q", "-"]);
}

fn head_commit(repo: &Path) -> Vec<u8> {
    let head = fs::read(repo.join(".git/HEAD")).unwrap();
    let named = head.strip_prefix(b"ref: ").unwrap().trim_ascii_end();
    fs::read(repo.join(".git").join(OsStr::from_bytes(named))).unwrap()
}

#[test]
fn a_program_the_repository_sets_does_not_start_beside_a_sibling_named_as_its_text() {
    let home = Home::new(Isolated::new("standin-folder-not-text").unwrap());
    let (repo, _sibling) = side_by_side(&home);
    let program = home.dir.join("fsmonitor.sh");
    home.program(&program, "fsmonitor-of-the-repository");
    home.real(&repo, &["config", "core.fsmonitor", &program.display().to_string()]);
    home.real(&repo, &["config", "core.untrackedCache", "false"]);
    fs::write(repo.join("new"), "y\n").unwrap();
    home.standin(&repo, &["status", "--short"]);
    assert_eq!(home.ran(), "", "git status started the repository's program");
}

#[test]
fn a_merge_inside_the_repository_leaves_the_sibling_named_as_its_text_alone() {
    let home = Home::new(Isolated::new("standin-merge-folder-not-text").unwrap());
    let (repo, sibling) = side_by_side(&home);
    a_branch_ahead(&home, &repo);
    a_branch_ahead(&home, &sibling);
    let sibling_before = head_commit(&sibling);
    home.standin(&repo, &["merge", "--ff-only", "up"]);
    assert_eq!(head_commit(&sibling), sibling_before, "the merge moved the sibling's branch");
    assert!(!sibling.join("b").exists(), "the merge wrote the sibling's files");
}

#[test]
fn a_merge_on_a_branch_whose_name_is_not_text_is_refused_and_changes_nothing() {
    let home = Home::new(Isolated::new("standin-branch-not-text").unwrap());
    let repo = home.repository("repo");
    a_branch_ahead(&home, &repo);
    let first = head_commit(&repo);
    for name in [b"refs/heads/x\xe9".as_slice(), "refs/heads/x\u{FFFD}".as_bytes()] {
        fs::write(repo.join(".git").join(OsStr::from_bytes(name)), &first).unwrap();
    }
    fs::write(repo.join(".git/HEAD"), b"ref: refs/heads/x\xe9\n").unwrap();
    let done = home.standin(&repo, &["merge", "--ff-only", "up"]);
    assert!(done.said().contains("name is not text"), "{}", done.said());
    assert_eq!(head_commit(&repo), first, "the branch moved");
    assert!(!repo.join("b").exists(), "the merge wrote files");
}

#[test]
fn a_home_folder_whose_name_is_not_text_is_refused_and_starts_nothing() {
    let home = Home::new(Isolated::new("standin-home-not-text").unwrap());
    let repo = home.repository("repo");
    let (not_text, as_text) = names();
    let program = home.dir.join("fsmonitor.sh");
    home.program(&program, "fsmonitor-of-the-home-settings");
    for folder in [home.dir.join(&not_text), home.dir.join(&as_text)] {
        fs::create_dir_all(&folder).unwrap();
    }
    fs::write(home.dir.join(&not_text).join("plain.inc"), format!("[core]\n\tfsmonitor = {}\n\tuntrackedCache = false\n", program.display())).unwrap();
    fs::write(home.dir.join(&as_text).join("plain.inc"), "").unwrap();
    home.real(&repo, &["config", "include.path", "~/plain.inc"]);
    fs::write(repo.join("new"), "y\n").unwrap();
    let done = home.standin_with(&repo, &["status", "--short"], &[(OsString::from("HOME"), home.dir.join(&not_text).into_os_string())]);
    assert_eq!(home.ran(), "", "git status started the program the home folder's settings name");
    assert!(done.said().contains("is not text"), "{}", done.said());
}
