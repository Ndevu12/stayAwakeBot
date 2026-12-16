//! Tests that replaying a merge changes none of the scanned repository's files and writes the tree
//! git's own merge writes.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use saw_git::history::GitHistory;
use saw_git::history::reads::HistoryReads;
use saw_git::calls::{CAT_FILE_BLOB, FETCH_SCANNED};
use saw_git::{Folders, Git, GitError, Request, prepare};
use saw_platform::sandbox::Isolated;

mod support;

const LONG_AGO: Duration = Duration::from_secs(1_000_000_000);

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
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
