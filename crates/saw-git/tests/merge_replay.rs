//! Tests that replaying a merge changes none of the scanned repository's files, copies every object
//! it stores, and writes the tree git's own merge writes.

#![cfg(unix)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use saw_git::history::GitHistory;
use saw_git::history::reads::HistoryReads;
use saw_git::merge::{CLEAN_DEVIATION, Limits, MergeChecks, MergeEvidence, ReadBudget, merge_evidence};
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;
use saw_utils::patterns::PatternError;

mod support;

const LONG_AGO: Duration = Duration::from_secs(1_000_000_000);

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

/// Give a git that runs the real one, except that it fails every command naming one subcommand.
fn failing(isolated: &Isolated, git: &Git, subcommand: &str) -> Git {
    let real = git.program.clone().unwrap();
    let program = isolated.folder(&format!("failing-{subcommand}")).unwrap().join("git");
    let script = format!("#!/bin/sh\nfor word in \"$@\"; do [ \"$word\" = {subcommand} ] && exit 1; done\nexec '{}' \"$@\"\n", real.display());
    fs::write(&program, script).unwrap();
    fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    Git { program: Some(program), ..git.clone() }
}

fn no_loader(_hunk: &str) -> Result<Option<String>, PatternError> {
    Ok(None)
}

fn evil_line(_path: &str, hunk: &str, _before: &str) -> Result<Option<String>, PatternError> {
    Ok(hunk.contains("evil").then(|| "evil line".to_string()))
}

/// Read one merge of a repository as a history scan does, giving what it flags and the notices it leaves.
fn read_merge(isolated: &Isolated, git: &Git, repo: &Path, merge: &str) -> (BTreeMap<String, String>, Vec<String>) {
    let history = GitHistory::new(repo, git, None, isolated.sandbox().scratch());
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay"));
    let limits = Limits::default();
    let checks = MergeChecks { loader: &no_loader, obfuscation: &evil_line, payload: None, limits: &limits };
    let notices = RefCell::new(Vec::new());
    let read: MergeEvidence<()> =
        merge_evidence(&history, merge, Some(replay.as_ref()), &checks, &ReadBudget::new(&limits), &|notice| notices.borrow_mut().push(notice)).unwrap();
    (read.flagged, notices.into_inner())
}
/// Build a repository whose merge brings in a line neither parent wrote, and give the merge and its parents.
fn evil_merge(isolated: &Isolated, git: &Git, name: &str) -> (PathBuf, String, String, String) {
    let repo = merged(isolated, git, name, "sha1", &[("a.txt", "a\n")], &[("b.txt", "b\n")], &[("c.txt", "c\n")]);
    fs::write(repo.join("c.txt"), "c\nevil\n").unwrap();
    make(git, &repo, &["commit", "-q", "-a", "--amend", "--no-edit"]);
    let (first, second) = parents(git, &repo);
    let merge = make(git, &repo, &["rev-parse", "HEAD"]);
    (repo, merge, first, second)
}

fn make(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[])
}

fn commit(git: &Git, repo: &Path, files: &[(&str, &str)]) -> String {
    for (rel, text) in files {
        fs::write(repo.join(rel), text).unwrap();
    }
    make(git, repo, &["add", "-A"]);
    make(git, repo, &["commit", "-q", "-m", "work"]);
    make(git, repo, &["rev-parse", "HEAD"])
}

/// Build a repository whose side branch and main both change it, merged into main by git.
fn merged(isolated: &Isolated, git: &Git, name: &str, format: &str, base: &[(&str, &str)], side: &[(&str, &str)], main: &[(&str, &str)]) -> PathBuf {
    let repo = isolated.folder(name).unwrap();
    make(git, &repo, &["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    commit(git, &repo, base);
    make(git, &repo, &["checkout", "-q", "-b", "side"]);
    commit(git, &repo, side);
    make(git, &repo, &["checkout", "-q", "main"]);
    commit(git, &repo, main);
    make(git, &repo, &["merge", "-q", "--no-ff", "-m", "merge", "side"]);
    repo
}

fn files_under(folder: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() { files_under(&path, found) } else { found.push(path) }
    }
}

/// Set every file under the objects folder to a time long ago, and read back each one's size and time.
fn aged_objects(repo: &Path) -> BTreeMap<PathBuf, (u64, u128)> {
    let mut files = Vec::new();
    files_under(&repo.join(".git").join("objects"), &mut files);
    for file in &files {
        File::open(file).unwrap().set_modified(SystemTime::UNIX_EPOCH + LONG_AGO).unwrap();
    }
    stamps(repo)
}

fn stamps(repo: &Path) -> BTreeMap<PathBuf, (u64, u128)> {
    let mut files = Vec::new();
    files_under(&repo.join(".git").join("objects"), &mut files);
    let stamp = |file: &PathBuf| {
        let meta = fs::metadata(file).unwrap();
        (meta.len(), meta.modified().unwrap().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos())
    };
    files.into_iter().map(|file| (file.clone(), stamp(&file))).collect()
}

fn parents(git: &Git, repo: &Path) -> (String, String) {
    (make(git, repo, &["rev-parse", "HEAD^1"]), make(git, repo, &["rev-parse", "HEAD^2"]))
}

#[test]
fn replaying_a_merge_the_repository_already_holds_leaves_its_object_files_untouched() {
    let isolated = Isolated::new("merge-replay-untouched").unwrap();
    let git = git_in(&isolated);
    let mut touched = Vec::new();
    for packed in [false, true] {
        let name = if packed { "packed" } else { "loose" };
        let repo = merged(&isolated, &git, name, "sha1", &[("a.txt", "a\n")], &[("b.txt", "b\n")], &[("c.txt", "c\n")]);
        if packed {
            make(&git, &repo, &["repack", "-q", "-a", "-d"]);
            make(&git, &repo, &["prune-packed"]);
        }
        let before = aged_objects(&repo);
        let (first, second) = parents(&git, &repo);
        let history = GitHistory::new(&repo, &git, None, isolated.sandbox().scratch());
        let replay = history.replay().unwrap_or_else(|_| panic!("{name}: no replay"));
        let merge = replay.merge_tree(&first, &second).unwrap_or_else(|| panic!("{name}: no merge"));
        assert_eq!(merge.tree, make(&git, &repo, &["rev-parse", "HEAD^{tree}"]), "{name}");
        let merge_commit = make(&git, &repo, &["rev-parse", "HEAD"]);
        assert_eq!(replay.objects().changed_paths(&merge.tree, &merge_commit, "AM"), Some(Default::default()), "{name}");
        drop(replay);
        let after = stamps(&repo);
        touched.extend(before.keys().filter(|file| after.get(*file) != before.get(*file)).map(|file| format!("{name}: {}", file.display())));
        assert_eq!(after.len(), before.len(), "{name}");
    }
    assert_eq!(touched, Vec::<String>::new());
}

#[test]
fn a_content_merge_writes_the_tree_gits_own_merge_writes() {
    let isolated = Isolated::new("merge-replay-content").unwrap();
    let git = git_in(&isolated);
    for format in ["sha1", "sha256"] {
        let lines = "1\n2\n3\n4\n5\n6\n";
        let repo = merged(&isolated, &git, format, format, &[("s.txt", lines)], &[("s.txt", "1 side\n2\n3\n4\n5\n6\n")], &[("s.txt", "1\n2\n3\n4\n5\n6 main\n")]);
        let (first, second) = parents(&git, &repo);
        let history = GitHistory::new(&repo, &git, None, isolated.sandbox().scratch());
        let replay = history.replay().unwrap_or_else(|_| panic!("{format}: no replay"));
        let merge = replay.merge_tree(&first, &second).unwrap_or_else(|| panic!("{format}: no merge"));
        assert_eq!(merge.tree, make(&git, &repo, &["merge-tree", "--write-tree", &first, &second]), "{format}");
        assert!(merge.conflicted.is_empty(), "{format}");
        let side_blob = make(&git, &repo, &["rev-parse", &format!("{second}:s.txt")]);
        assert_eq!(replay.objects().blob_text(&side_blob).as_deref(), Some("1 side\n2\n3\n4\n5\n6\n"), "{format}");
    }
}

fn criss_cross(isolated: &Isolated, git: &Git) -> (PathBuf, String, String, String) {
    let repo = isolated.folder("criss-cross").unwrap();
    make(git, &repo, &["init", "-q", "-b", "main"]);
    let edit = |find: &str, line: &str| {
        let text = fs::read_to_string(repo.join("f")).unwrap().replace(&format!("{find}\n"), &format!("{line}\n"));
        commit(git, &repo, &[("f", text.as_str())]);
    };
    commit(git, &repo, &[("f", "1\n2\n3\n4\n5\n6\n7\n8\n9\n")]);
    make(git, &repo, &["checkout", "-q", "-b", "x"]);
    edit("1", "1x");
    make(git, &repo, &["checkout", "-q", "main"]);
    edit("9", "9m");
    make(git, &repo, &["checkout", "-q", "-b", "y", "main"]);
    make(git, &repo, &["merge", "-q", "--no-edit", "x"]);
    edit("5", "5y");
    make(git, &repo, &["checkout", "-q", "x"]);
    make(git, &repo, &["merge", "-q", "--no-edit", "main"]);
    edit("3", "3x");
    make(git, &repo, &["checkout", "-q", "y"]);
    edit("7", "7y");
    make(git, &repo, &["checkout", "-q", "x"]);
    make(git, &repo, &["merge", "-q", "--no-edit", "y"]);
    let (first, second) = parents(git, &repo);
    let merge = make(git, &repo, &["rev-parse", "HEAD"]);
    (repo, merge, first, second)
}

#[test]
fn a_copy_replays_a_criss_cross_merge_as_git_does() {
    let isolated = Isolated::new("merge-replay-criss-cross").unwrap();
    let git = git_in(&isolated);
    let (repo, _merge, first, second) = criss_cross(&isolated, &git);
    assert_eq!(make(&git, &repo, &["merge-base", "--all", &first, &second]).lines().count(), 2);
    let history = GitHistory::new(&repo, &git, None, isolated.sandbox().scratch());
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay"));
    let clean = replay.merge_tree(&first, &second).unwrap_or_else(|| panic!("no merge"));
    assert_eq!(clean.tree, make(&git, &repo, &["merge-tree", "--write-tree", &first, &second]));
    assert_eq!(replay.notices(), Vec::<String>::new());
}

#[test]
fn hidden_refs_leave_the_copy_whole_and_the_merge_flagged() {
    let isolated = Isolated::new("merge-replay-hidden-refs").unwrap();
    let git = git_in(&isolated);
    for setting in ["transfer.hideRefs", "uploadpack.hideRefs"] {
        let (repo, merge, _, _) = evil_merge(&isolated, &git, setting);
        make(&git, &repo, &["config", setting, "refs"]);
        let (flagged, notices) = read_merge(&isolated, &git, &repo, &merge);
        assert_eq!(flagged.get("c.txt").map(String::as_str), Some(CLEAN_DEVIATION), "{setting}");
        assert_eq!(notices, Vec::<String>::new(), "{setting}");
    }
}

#[test]
fn a_merge_no_ref_reaches_is_replayed_from_the_copy() {
    let isolated = Isolated::new("merge-replay-dangling").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, _, _) = evil_merge(&isolated, &git, "dangling");
    make(&git, &repo, &["reset", "-q", "--hard", "HEAD^1"]);
    make(&git, &repo, &["reflog", "expire", "--expire=now", "--all"]);
    assert!(make(&git, &repo, &["fsck", "--unreachable", "--no-reflogs"]).contains(&merge));
    let (flagged, notices) = read_merge(&isolated, &git, &repo, &merge);
    assert_eq!(flagged.get("c.txt").map(String::as_str), Some(CLEAN_DEVIATION));
    assert_eq!(notices, Vec::<String>::new());
}

#[test]
fn a_copy_that_fails_borrows_the_objects_in_place_with_one_notice_and_the_same_findings() {
    let isolated = Isolated::new("merge-replay-copy-fails").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, _, _) = evil_merge(&isolated, &git, "copied");
    let (copied, none) = read_merge(&isolated, &git, &repo, &merge);
    assert_eq!(none, Vec::<String>::new());
    for subcommand in ["index-pack", "pack-objects"] {
        let (borrowed, notices) = read_merge(&isolated, &failing(&isolated, &git, subcommand), &repo, &merge);
        assert_eq!(borrowed, copied, "{subcommand}");
        assert_eq!(notices.len(), 1, "{subcommand}");
        assert!(notices[0].contains("could not be copied") && notices[0].contains("borrowing them in place"), "{}", notices[0]);
    }
    assert_eq!(copied.get("c.txt").map(String::as_str), Some(CLEAN_DEVIATION));
}

#[test]
fn a_merge_git_cannot_replay_from_a_whole_copy_is_read_against_its_first_parent_as_before() {
    let isolated = Isolated::new("merge-replay-unreplayed").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, _, _) = evil_merge(&isolated, &git, "unreplayed");
    let (flagged, notices) = read_merge(&isolated, &failing(&isolated, &git, "merge-tree"), &repo, &merge);
    assert_eq!(notices, Vec::<String>::new());
    assert!(flagged.contains_key("c.txt"));
}

#[test]
fn a_merge_made_after_the_copy_is_replayed_by_borrowing_the_objects_with_one_notice() {
    let isolated = Isolated::new("merge-replay-after-copy").unwrap();
    let git = git_in(&isolated);
    let repo = merged(&isolated, &git, "later", "sha1", &[("a.txt", "a\n")], &[("b.txt", "b\n")], &[("c.txt", "c\n")]);
    let (first, second) = parents(&git, &repo);
    let history = GitHistory::new(&repo, &git, None, isolated.sandbox().scratch());
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay"));
    assert!(replay.merge_tree(&first, &second).is_some());
    assert_eq!(replay.notices(), Vec::<String>::new());
    make(&git, &repo, &["checkout", "-q", "side"]);
    commit(&git, &repo, &[("d.txt", "d\n")]);
    make(&git, &repo, &["checkout", "-q", "main"]);
    commit(&git, &repo, &[("e.txt", "e\n")]);
    make(&git, &repo, &["merge", "-q", "--no-ff", "-m", "again", "side"]);
    let (later_first, later_second) = parents(&git, &repo);
    let later = replay.merge_tree(&later_first, &later_second).unwrap_or_else(|| panic!("no later merge"));
    assert_eq!(later.tree, make(&git, &repo, &["rev-parse", "HEAD^{tree}"]));
    let notices = replay.notices();
    assert_eq!(notices.len(), 1);
    assert!(notices[0].contains("the copy lacks") && notices[0].contains("borrowing them in place"), "{}", notices[0]);
}
