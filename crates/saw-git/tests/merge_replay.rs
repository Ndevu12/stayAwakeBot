//! Tests for replaying a merge of two commits in a repository saw owns.

#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use saw_git::history::GitHistory;
use saw_git::merge::{Limits, MergeChecks, ReadBudget, UNSEEN_CALLS_REASON_PREFIX, merge_evidence};
use saw_git::history::reads::HistoryReads;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::Scratch;

mod support;

fn write_and_commit(git: &Git, repo: &Path, names: &[&[u8]], text: &str, message: &str) -> String {
    for name in names {
        fs::write(repo.join(OsStr::from_bytes(name)), text).unwrap();
    }
    support::fixture_git(&git.inherited, repo, &["add", "-A"], &[]);
    support::fixture_git(&git.inherited, repo, &["commit", "-q", "-m", message], &[]);
    support::fixture_git(&git.inherited, repo, &["rev-parse", "HEAD"], &[])
}

#[test]
fn a_conflict_at_a_name_git_would_quote_is_named_as_the_merge_reads_it_names() {
    let isolated = Isolated::new("merge-replay-names").unwrap();
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let repo = isolated.folder("repo").unwrap();
    support::fixture_git(&git.inherited, &repo, &["init", "-q"], &[]);
    let names: [&[u8]; 3] = ["café.js".as_bytes(), b"c\xff.js", b"plain.js"];
    write_and_commit(&git, &repo, &names, "base\n", "base");
    support::fixture_git(&git.inherited, &repo, &["checkout", "-q", "-b", "theirs"], &[]);
    let theirs = write_and_commit(&git, &repo, &names, "theirs\n", "theirs");
    support::fixture_git(&git.inherited, &repo, &["checkout", "-q", "HEAD~1"], &[]);
    let ours = write_and_commit(&git, &repo, &names, "ours\n", "ours");
    let scratch = Scratch::new(isolated.folder("tmp").unwrap(), isolated.folder("kept").unwrap());
    let history = GitHistory::new(&repo, &git, None, &scratch);
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay repository"));
    let merged = replay.merge_tree(&ours, &theirs).expect("git replays the merge");
    let changed = history.objects().changed_paths(&ours, &theirs, "AM").expect("the parents' changes are listed");
    assert_eq!(changed.len(), 3, "{changed:?}");
    assert_eq!(merged.conflicted, changed);
    assert!(merged.conflicted.contains("café.js"), "{:?}", merged.conflicted);
    assert!(merged.conflicted.contains("c\u{FFFD}.js"), "{:?}", merged.conflicted);
}

#[test]
fn a_clean_replay_names_no_conflicted_path() {
    let isolated = Isolated::new("merge-replay-clean").unwrap();
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let repo = isolated.folder("repo").unwrap();
    support::fixture_git(&git.inherited, &repo, &["init", "-q"], &[]);
    write_and_commit(&git, &repo, &["café.js".as_bytes()], "base\n", "base");
    support::fixture_git(&git.inherited, &repo, &["checkout", "-q", "-b", "theirs"], &[]);
    let theirs = write_and_commit(&git, &repo, &[b"other.js"], "theirs\n", "theirs");
    support::fixture_git(&git.inherited, &repo, &["checkout", "-q", "HEAD~1"], &[]);
    let ours = write_and_commit(&git, &repo, &["café.js".as_bytes()], "ours\n", "ours");
    let scratch = Scratch::new(isolated.folder("tmp").unwrap(), isolated.folder("kept").unwrap());
    let history = GitHistory::new(&repo, &git, None, &scratch);
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay repository"));
    let merged = replay.merge_tree(&ours, &theirs).expect("git replays the merge");
    assert_eq!(merged.conflicted, BTreeSet::new());
    assert!(matches!(merged.tree.len(), 40 | 64), "{:?}", merged.tree);
}

/// Record a merge of two sides that conflict at each name, writing the resolution at each.
fn resolve_conflict(git: &Git, repo: &Path, names: &[&[u8]], resolution: &str) -> String {
    write_and_commit(git, repo, names, "line\n", "start");
    support::fixture_git(&git.inherited, repo, &["checkout", "-q", "-b", "side"], &[]);
    let side = write_and_commit(git, repo, names, "feat side\n", "side");
    support::fixture_git(&git.inherited, repo, &["checkout", "-q", "HEAD~1"], &[]);
    let main = write_and_commit(git, repo, names, "main side\n", "main");
    for name in names {
        fs::write(repo.join(OsStr::from_bytes(name)), resolution).unwrap();
    }
    support::fixture_git(&git.inherited, repo, &["add", "-A"], &[]);
    let tree = support::fixture_git(&git.inherited, repo, &["write-tree"], &[]);
    support::fixture_git(&git.inherited, repo, &["commit-tree", &tree, "-p", &main, "-p", &side, "-m", "merge"], &[])
}

/// Read why each path of one resolution recorded at app.js and café.js is flagged, over a real replay.
fn flagged_resolution(resolution: &str) -> BTreeMap<String, String> {
    let isolated = Isolated::new("merge-replay-resolution").unwrap();
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let repo = isolated.folder("repo").unwrap();
    support::fixture_git(&git.inherited, &repo, &["init", "-q"], &[]);
    let merge = resolve_conflict(&git, &repo, &[b"app.js", "café.js".as_bytes()], resolution);
    let scratch = Scratch::new(isolated.folder("tmp").unwrap(), isolated.folder("kept").unwrap());
    let history = GitHistory::new(&repo, &git, None, &scratch);
    let limits = Limits::default();
    let no_loader = |_: &str| Ok(None);
    let no_obfuscation = |_: &str, _: &str, _: &str| Ok(None);
    let checks: MergeChecks<'_, ()> = MergeChecks { loader: &no_loader, obfuscation: &no_obfuscation, payload: None, limits: &limits };
    merge_evidence(&history, &merge, None, &checks, &ReadBudget::new(&limits), &|_| {}).expect("the merge is read").flagged
}

#[test]
fn a_resolution_from_what_the_sides_wrote_is_clean_whatever_the_name() {
    assert_eq!(flagged_resolution("feat side\nmain side\n"), BTreeMap::new());
}

#[test]
fn a_resolution_that_calls_what_neither_side_has_is_flagged_whatever_the_name() {
    let reason = format!("{UNSEEN_CALLS_REASON_PREFIX} readSecrets");
    let every = BTreeMap::from([("app.js".to_string(), reason.clone()), ("café.js".to_string(), reason)]);
    assert_eq!(flagged_resolution("feat side\nmain side\nconst stolen = readSecrets();\n"), every);
}
