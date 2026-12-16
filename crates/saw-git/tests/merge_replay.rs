//! Tests for replaying a merge of two commits in a repository saw owns.

#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use saw_git::history::GitHistory;
use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_git::merge::{HistoryError, Limits, MergeChecks, ParentsWrote, PayloadCheck, ReadBudget, UNSEEN_CALLS_REASON_PREFIX, merge_evidence};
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
fn conflicted_names_that_differ_in_one_byte_stay_apart_and_are_found_in_each_parent() {
    let isolated = Isolated::new("merge-replay-names").unwrap();
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let repo = isolated.folder("repo").unwrap();
    support::fixture_git(&git.inherited, &repo, &["init", "-q"], &[]);
    let names: [&[u8]; 4] = ["café.js".as_bytes(), b"c\xfe.js", b"c\xff.js", b"plain.js"];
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
    let exact: BTreeSet<SurrogateText> = names.iter().map(|name| decoded(name)).collect();
    assert_eq!(changed, exact);
    assert_eq!(merged.conflicted, exact);
    for name in &exact {
        for parent in [&ours, &theirs] {
            assert!(matches!(history.objects().entry_at(parent, name), Some(Some(_))), "{name:?} not found in {parent}");
        }
    }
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

/// The names each resolution is recorded at: plain, accented, and two that differ in one byte that is not UTF-8.
const RESOLVED_NAMES: [&[u8]; 4] = [b"app.js", "café.js".as_bytes(), b"c\xfe.js", b"c\xff.js"];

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

/// Read why each path of one resolution recorded at four names is flagged, over a real replay.
fn flagged_resolution(resolution: &str) -> BTreeMap<SurrogateText, String> {
    let isolated = Isolated::new("merge-replay-resolution").unwrap();
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let repo = isolated.folder("repo").unwrap();
    support::fixture_git(&git.inherited, &repo, &["init", "-q"], &[]);
    let merge = resolve_conflict(&git, &repo, &RESOLVED_NAMES, resolution);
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
    let every: BTreeMap<SurrogateText, String> = RESOLVED_NAMES.iter().map(|name| (decoded(name), reason.clone())).collect();
    assert_eq!(flagged_resolution("feat side\nmain side\nconst stolen = readSecrets();\n"), every);
}



/// Names every file it is asked about as carrying a payload.
struct EveryFile;

impl PayloadCheck for EveryFile {
    type Payload = ();

    fn check(&self, _path: &str, _merged: &str, _earlier: &mut dyn FnMut() -> Result<Vec<String>, HistoryError>, _parents: &ParentsWrote<'_>) -> Result<Option<()>, HistoryError> {
        Ok(Some(()))
    }
}

#[test]
fn files_a_merge_brings_in_under_names_that_differ_in_one_byte_are_each_flagged_and_checked() {
    let isolated = Isolated::new("merge-replay-born").unwrap();
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let repo = isolated.folder("repo").unwrap();
    support::fixture_git(&git.inherited, &repo, &["init", "-q"], &[]);
    write_and_commit(&git, &repo, &[b"a.txt"], "a\n", "start");
    support::fixture_git(&git.inherited, &repo, &["checkout", "-q", "-b", "side"], &[]);
    let side = write_and_commit(&git, &repo, &[b"b.txt"], "b\n", "side");
    support::fixture_git(&git.inherited, &repo, &["checkout", "-q", "HEAD~1"], &[]);
    let main = write_and_commit(&git, &repo, &[b"a.txt"], "a2\n", "main");
    let born: [&[u8]; 2] = [b"dup\xfe.txt", b"dup\xff.txt"];
    fs::write(repo.join("b.txt"), "b\n").unwrap();
    for name in born {
        fs::write(repo.join(OsStr::from_bytes(name)), "born\n").unwrap();
    }
    support::fixture_git(&git.inherited, &repo, &["add", "-A"], &[]);
    let tree = support::fixture_git(&git.inherited, &repo, &["write-tree"], &[]);
    let merge = support::fixture_git(&git.inherited, &repo, &["commit-tree", &tree, "-p", &main, "-p", &side, "-m", "merge"], &[]);
    let scratch = Scratch::new(isolated.folder("tmp").unwrap(), isolated.folder("kept").unwrap());
    let history = GitHistory::new(&repo, &git, None, &scratch);
    let limits = Limits::default();
    let no_loader = |_: &str| Ok(None);
    let no_obfuscation = |_: &str, _: &str, _: &str| Ok(None);
    let checks = MergeChecks { loader: &no_loader, obfuscation: &no_obfuscation, payload: Some(&EveryFile as &dyn PayloadCheck<Payload = ()>), limits: &limits };
    let read = merge_evidence(&history, &merge, None, &checks, &ReadBudget::new(&limits), &|_| {}).expect("the merge is read");
    let exact: BTreeSet<SurrogateText> = born.iter().map(|name| decoded(name)).collect();
    assert_eq!(read.flagged.keys().cloned().collect::<BTreeSet<_>>(), exact);
    assert_eq!(read.payloads.keys().cloned().collect::<BTreeSet<_>>(), exact);
    assert_eq!(read.unread, Vec::<String>::new());
}

/// Names a file holding MARKER as carrying a payload, unless a file a parent changed holds it.
struct MarkerNoParentWrote;

impl PayloadCheck for MarkerNoParentWrote {
    type Payload = ();

    fn check(&self, _path: &str, merged: &str, _earlier: &mut dyn FnMut() -> Result<Vec<String>, HistoryError>, parents: &ParentsWrote<'_>) -> Result<Option<()>, HistoryError> {
        let held = parents.holds(&SurrogateText::from("MARKER"), None, "every file")?;
        Ok((merged.contains("MARKER") && !held).then_some(()))
    }
}

#[test]
fn a_payload_a_side_wrote_under_a_name_that_is_not_utf8_stays_a_payload_of_the_merge() {
    let isolated = Isolated::new("merge-replay-side-payload").unwrap();
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let repo = isolated.folder("repo").unwrap();
    support::fixture_git(&git.inherited, &repo, &["init", "-q"], &[]);
    write_and_commit(&git, &repo, &[b"a.txt"], "a\n", "start");
    support::fixture_git(&git.inherited, &repo, &["checkout", "-q", "-b", "side"], &[]);
    fs::create_dir(repo.join(OsStr::from_bytes(b"w\xfe"))).unwrap();
    let side = write_and_commit(&git, &repo, &[b"w\xfe/.gitignore"], "MARKER\n", "side");
    support::fixture_git(&git.inherited, &repo, &["checkout", "-q", "HEAD~1"], &[]);
    let main = write_and_commit(&git, &repo, &[b"a.txt"], "a2\n", "main");
    fs::create_dir_all(repo.join(OsStr::from_bytes(b"w\xfe"))).unwrap();
    fs::write(repo.join(OsStr::from_bytes(b"w\xfe/.gitignore")), "MARKER\n").unwrap();
    fs::create_dir_all(repo.join("tools")).unwrap();
    fs::write(repo.join("tools/.gitignore"), "MARKER\n").unwrap();
    support::fixture_git(&git.inherited, &repo, &["add", "-A"], &[]);
    let tree = support::fixture_git(&git.inherited, &repo, &["write-tree"], &[]);
    let merge = support::fixture_git(&git.inherited, &repo, &["commit-tree", &tree, "-p", &main, "-p", &side, "-m", "merge"], &[]);
    let scratch = Scratch::new(isolated.folder("tmp").unwrap(), isolated.folder("kept").unwrap());
    let history = GitHistory::new(&repo, &git, None, &scratch);
    let limits = Limits::default();
    let no_loader = |_: &str| Ok(None);
    let no_obfuscation = |_: &str, _: &str, _: &str| Ok(None);
    let checks = MergeChecks { loader: &no_loader, obfuscation: &no_obfuscation, payload: Some(&MarkerNoParentWrote as &dyn PayloadCheck<Payload = ()>), limits: &limits };
    let read = merge_evidence(&history, &merge, None, &checks, &ReadBudget::new(&limits), &|_| {}).expect("the merge is read");
    assert_eq!(read.payloads.keys().collect::<Vec<_>>(), [&SurrogateText::from("tools/.gitignore")]);
}
