//! Tests that replaying a merge changes none of the scanned repository's files and writes the tree
//! git's own merge writes.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use saw_git::history::GitHistory;
use saw_git::history::reads::{HistoryReads, ReplayError};
use saw_git::calls::{CAT_FILE_BLOB, FETCH_SCANNED};
use saw_git::{Folders, Git, GitError, Request, prepare};
use saw_platform::sandbox::Isolated;

mod support;

const LONG_AGO: Duration = Duration::from_secs(1_000_000_000);
const WHOLE_FETCH_FAILS: &str = "case \" $* \" in *\" fetch \"*\"+refs/*:refs/*\"*) case \" $* \" in *--filter=blob:none*) ;; *) exit 1;; esac;; esac\n";

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

/// Give a git that runs the real one, except that its upload-pack first runs a shell line, and that
/// it fails a fetch of every object when asked to.
fn upload_pack_running(isolated: &Isolated, git: &Git, line: &str, whole_fetch_fails: bool) -> Git {
    let real = git.program.clone().unwrap();
    let program = isolated.folder("wrapped").unwrap().join("git");
    let refusal = if whole_fetch_fails { WHOLE_FETCH_FAILS } else { "" };
    let script = format!("#!/bin/sh\n{refusal}for word in \"$@\"; do [ \"$word\" = upload-pack ] && {{ {line}; }}; done\nexec '{}' \"$@\"\n", real.display());
    fs::write(&program, script).unwrap();
    fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    Git { program: Some(program), ..git.clone() }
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

#[test]
fn a_blob_the_repository_lacks_gives_no_merge_and_no_text() {
    let isolated = Isolated::new("merge-replay-missing").unwrap();
    let git = git_in(&isolated);
    let lines = "1\n2\n3\n4\n5\n6\n";
    let repo = merged(&isolated, &git, "missing", "sha1", &[("s.txt", lines)], &[("s.txt", "1 side\n2\n3\n4\n5\n6\n")], &[("s.txt", "1\n2\n3\n4\n5\n6 main\n")]);
    let (first, second) = parents(&git, &repo);
    let side_blob = make(&git, &repo, &["rev-parse", &format!("{second}:s.txt")]);
    fs::remove_file(repo.join(".git").join("objects").join(&side_blob[..2]).join(&side_blob[2..])).unwrap();
    let history = GitHistory::new(&repo, &git, None, isolated.sandbox().scratch());
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay"));
    assert_eq!(replay.merge_tree(&first, &second), None);
    assert_eq!(replay.objects().blob_text(&side_blob), None);
}

#[test]
fn only_a_repository_this_run_created_fetches_and_only_from_this_machine() {
    let isolated = Isolated::new("merge-replay-fetching").unwrap();
    let git = git_in(&isolated);
    let created = isolated.folder("created.git").unwrap();
    saw_git::own(&created);
    let blob = "0123456789abcdef0123456789abcdef01234567";
    let mut reading = Request::new(Some(&created), CAT_FILE_BLOB.with(&[blob]));
    reading.fetches_missing_objects = true;
    let fetching = Request::new(Some(&created), FETCH_SCANNED.call());
    for (request, lazy) in [(&reading, None), (&fetching, Some("1"))] {
        let prepared = prepare(request, git.program.as_deref(), &git.folders, &git.inherited).unwrap();
        assert_eq!(prepared.env.get(OsStr::new("GIT_ALLOW_PROTOCOL")).and_then(|value| value.to_str()), Some("file"));
        assert_eq!(prepared.env.get(OsStr::new("GIT_NO_LAZY_FETCH")).and_then(|value| value.to_str()), lazy);
        assert!(prepared.leading_args.iter().any(|arg| arg == "protocol.file.allow=always"));
        assert!(prepared.leading_args.iter().any(|arg| arg == "protocol.allow=never"));
    }
    let elsewhere = isolated.folder("scanned").unwrap();
    for mut request in [Request::new(Some(&elsewhere), CAT_FILE_BLOB.with(&[blob])), Request::new(None, FETCH_SCANNED.call())] {
        request.fetches_missing_objects = request.call.shape().subcommand() == "cat-file";
        assert!(matches!(prepare(&request, git.program.as_deref(), &git.folders, &git.inherited), Err(GitError::Refused(_))));
    }
}

#[test]
fn a_scanned_repository_that_cannot_serve_its_objects_gives_the_warning_and_no_replay() {
    let isolated = Isolated::new("merge-replay-unserved").unwrap();
    let git = git_in(&isolated);
    let (repo, ..) = evil_merge(&isolated, &git, "unserved");
    let refusing = upload_pack_running(&isolated, &git, "exit 1", false);
    let history = GitHistory::new(&repo, &refusing, None, isolated.sandbox().scratch());
    let Err(ReplayError::Unavailable(warning)) = history.replay() else { panic!("a replay was made") };
    assert!(warning.starts_with(&format!("saw: the clean merge could not be replayed for {}: ", repo.display())), "{warning}");
}

#[test]
fn a_failed_prefetch_gives_no_warning_and_reads_what_the_repository_reads() {
    let isolated = Isolated::new("merge-replay-prefetch-failed").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, first, second) = evil_merge(&isolated, &git, "broken-ref");
    fs::write(repo.join(".git").join("refs").join("heads").join("broken"), "1111111111111111111111111111111111111111\n").unwrap();
    let history = GitHistory::new(&repo, &git, None, isolated.sandbox().scratch());
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay"));
    let clean = replay.merge_tree(&first, &second).unwrap_or_else(|| panic!("no merge"));
    assert_eq!(clean.tree, make(&git, &repo, &["merge-tree", "--write-tree", &first, &second]));
    replay.fetch_for_reading(&merge, &[first.clone(), second.clone()], &clean.tree);
    let changed: Vec<String> = replay.objects().changed_paths(&clean.tree, &merge, "AM").unwrap().into_iter().collect();
    assert_eq!(changed, ["c.txt"]);
    assert_eq!(replay.objects().added_text(&clean.tree, &merge, "c.txt"), history.objects().added_text(&clean.tree, &merge, "c.txt"));
    assert_eq!(replay.objects().added_text(&clean.tree, &merge, "c.txt").as_deref(), Some("evil"));
}

#[test]
fn reading_a_merge_after_its_prefetch_in_a_partial_clone_fetches_nothing_more() {
    let isolated = Isolated::new("merge-replay-prefetch").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, first, second) = evil_merge(&isolated, &git, "prefetched");
    let served = isolated.folder("served").unwrap().join("count");
    let counting = upload_pack_running(&isolated, &git, &format!("echo served >> '{}'", served.display()), true);
    let history = GitHistory::new(&repo, &counting, None, isolated.sandbox().scratch());
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay"));
    let clean = replay.merge_tree(&first, &second).unwrap_or_else(|| panic!("no merge"));
    replay.fetch_for_reading(&merge, &[first.clone(), second.clone()], &clean.tree);
    let reads = replay.objects();
    for treeish in [clean.tree.as_str(), &merge, &first] {
        let entry = reads.entry_at(treeish, "c.txt").unwrap().unwrap();
        assert!(reads.blob_text(&entry.oid).is_some(), "{treeish}");
    }
    assert_eq!(reads.added_text(&clean.tree, &merge, "c.txt").as_deref(), Some("evil"));
    assert_eq!(fs::read_to_string(&served).unwrap().lines().count(), 2);
}

/// Build a merge of two branches that each merged the other, its parents holding two merge bases
/// git merges first, and give the merge and its parents.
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
fn a_whole_clone_replays_a_criss_cross_merge_as_git_does_and_never_fetches_again() {
    let isolated = Isolated::new("merge-replay-criss-cross").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, first, second) = criss_cross(&isolated, &git);
    assert_eq!(make(&git, &repo, &["merge-base", "--all", &first, &second]).lines().count(), 2);
    let served = isolated.folder("served").unwrap().join("count");
    let counting = upload_pack_running(&isolated, &git, &format!("echo served >> '{}'", served.display()), false);
    let history = GitHistory::new(&repo, &counting, None, isolated.sandbox().scratch());
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay"));
    let clean = replay.merge_tree(&first, &second).unwrap_or_else(|| panic!("no merge"));
    assert_eq!(clean.tree, make(&git, &repo, &["merge-tree", "--write-tree", &first, &second]));
    replay.fetch_for_reading(&merge, &[first.clone(), second.clone()], &clean.tree);
    for treeish in [clean.tree.as_str(), &merge, &first, &second] {
        let entry = replay.objects().entry_at(treeish, "f").unwrap().unwrap();
        assert!(replay.objects().blob_text(&entry.oid).is_some(), "{treeish}");
    }
    assert_eq!(fs::read_to_string(&served).unwrap().lines().count(), 1);
}

#[test]
fn a_merge_a_partial_clone_cannot_replay_gives_the_warning() {
    let isolated = Isolated::new("merge-replay-partial-warning").unwrap();
    let git = git_in(&isolated);
    let lines = "1\n2\n3\n4\n5\n6\n";
    let repo = merged(&isolated, &git, "unreplayed", "sha1", &[("s.txt", lines)], &[("s.txt", "1 side\n2\n3\n4\n5\n6\n")], &[("s.txt", "1\n2\n3\n4\n5\n6 main\n")]);
    let (first, second) = parents(&git, &repo);
    let merge = make(&git, &repo, &["rev-parse", "HEAD"]);
    let side_blob = make(&git, &repo, &["rev-parse", &format!("{second}:s.txt")]);
    fs::remove_file(repo.join(".git").join("objects").join(&side_blob[..2]).join(&side_blob[2..])).unwrap();
    let history = GitHistory::new(&repo, &git, None, isolated.sandbox().scratch());
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay"));
    assert_eq!(replay.merge_tree(&first, &second), None);
    let warning = replay.unreplayed_warning(&merge).unwrap_or_else(|| panic!("no warning"));
    assert!(warning.starts_with(&format!("saw: the clean merge could not be replayed for {}: ", repo.display())), "{warning}");
}
