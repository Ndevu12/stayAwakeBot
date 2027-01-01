//! Tests for opening an evidence bundle and reading what the opened repository holds.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};

use saw_git::evidence_repository::{EvidenceRepository, open_bundle};
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

mod support;

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn make(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[])
}

/// Bundle a repository with one commit holding `text` in `notes.txt`, its objects left uncompressed.
fn bundled(isolated: &Isolated, git: &Git, text: &str) -> PathBuf {
    let repo = isolated.folder("repo").unwrap();
    make(git, &repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("notes.txt"), text).unwrap();
    make(git, &repo, &["-c", "core.compression=0", "add", "notes.txt"]);
    make(git, &repo, &["-c", "core.compression=0", "commit", "-q", "-m", "start"]);
    let bundle = isolated.root().join("repo.bundle");
    make(git, &repo, &["-c", "pack.compression=0", "bundle", "create", "-q", bundle.to_str().unwrap(), "--all"]);
    bundle
}

#[test]
fn a_capability_line_inside_the_packed_content_never_sets_the_object_format() {
    let isolated = Isolated::new("evidence-bundle-header").unwrap();
    let git = git_in(&isolated);
    let bundle = bundled(&isolated, &git, "plain\n@object-format=sha256\n");
    let bytes = fs::read(&bundle).unwrap();
    assert!(bytes.windows(23).any(|window| window == b"\n@object-format=sha256\n"), "case 1: the packed content holds the line");
    let place = isolated.root().join("opened.git");
    assert_eq!(open_bundle(&git, &place, &bundle), Ok(()), "case 1");
}

#[test]
fn a_blob_git_cannot_give_is_kept_as_a_fault_and_an_empty_blob_is_read_as_empty() {
    let isolated = Isolated::new("evidence-blob-fault").unwrap();
    let git = git_in(&isolated);
    let bundle = bundled(&isolated, &git, "");
    let place = isolated.root().join("opened.git");
    open_bundle(&git, &place, &bundle).unwrap();
    let opened = EvidenceRepository::new(&git, &place);
    let empty = make(&git, &isolated.root().join("repo"), &["rev-parse", "HEAD:notes.txt"]);
    assert_eq!((opened.blob_content(empty.trim()), opened.faults().len()), (Some(Vec::new()), 0), "case 1");
    assert_eq!(opened.blob_content(&"1".repeat(40)), None, "case 2");
    assert_eq!(opened.faults().len(), 1, "case 2");
}
