//! Tests for asking a repository's history when a line of a file went in.

#![cfg(unix)]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};

use saw_git::went_in::WentInQuestions;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_escape::decoded;

mod support;

fn committed(git: &Git, repo: &Path, path: &[u8], message: &str) -> String {
    support::fixture_git(&git.inherited, repo, &["add", "--"], &[OsStr::from_bytes(path)]);
    support::fixture_git(&git.inherited, repo, &["commit", "-q", "-m", message], &[]);
    support::fixture_git(&git.inherited, repo, &["rev-parse", "HEAD"], &[])
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn a_line_of_a_file_whose_name_is_not_utf8_is_dated_by_its_own_commit() {
    let isolated = Isolated::new("went-in-line").unwrap();
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let repo = isolated.folder("repo").unwrap();
    support::fixture_git(&git.inherited, &repo, &["init", "-q"], &[]);
    let name = b"c\xff.js";
    fs::write(repo.join(OsStr::from_bytes(name)), "one\ntwo\nthree\n").unwrap();
    committed(&git, &repo, name, "first");
    fs::write(repo.join(OsStr::from_bytes(name)), "one\nTWO\nthree\n").unwrap();
    let second = committed(&git, &repo, name, "second");
    fs::write(repo.join("other.txt"), "other\n").unwrap();
    committed(&git, &repo, b"other.txt", "third");
    let questions = WentInQuestions::new(&git, None, &repo, Instant::now() + Duration::from_secs(60));
    let answer = questions.line_last_written(2, &decoded(name)).unwrap_or_default();
    assert!(answer.starts_with(&format!("{second} ")), "{answer:?}");
}
