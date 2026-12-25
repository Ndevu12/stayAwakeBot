//! Tests for reading a merge whose replay conflicted, at names plain, accented and not UTF-8.

#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use saw_git::history::GitHistory;
use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_git::merge::{HistoryError, Limits, MergeChecks, ParentsWrote, PayloadCheck, ReadBudget, RESOLUTION_WROTE_PREFIX, merge_evidence};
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
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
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
    assert_eq!(merged.conflicted.keys().cloned().collect::<BTreeSet<_>>(), exact);
    assert!(merged.conflicted.values().all(|versions| versions.base.is_some() && versions.ours.is_some() && versions.theirs.is_some()));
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
    assert_eq!(merged.conflicted, BTreeMap::new());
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
    let checks: MergeChecks<'_, ()> = MergeChecks { loader: &no_loader, obfuscation: &no_obfuscation, payload: None, limits: &limits, judged: None };
    merge_evidence(&history, &merge, None, &checks, &ReadBudget::new(&limits), &|_| {}).expect("the merge is read").flagged
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn a_resolution_from_what_the_sides_wrote_is_clean_whatever_the_name() {
    assert_eq!(flagged_resolution("feat side\nmain side\n"), BTreeMap::new());
}

/// Read why one resolution recorded at every name is flagged, the same reason at each.
fn flagged_everywhere(resolution: &str, reason: &str) {
    let every: BTreeMap<SurrogateText, String> = RESOLVED_NAMES.iter().map(|name| (decoded(name), format!("{RESOLUTION_WROTE_PREFIX} {reason}"))).collect();
    assert_eq!(flagged_resolution(resolution), every, "{resolution:?}");
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn a_resolution_that_writes_text_no_version_holds_is_flagged_whatever_the_name() {
    flagged_everywhere("feat side\nmain side\nconst stolen = readSecrets();\n", "text no version of the conflict holds: const, readSecrets, stolen");
    flagged_everywhere("feat side\nmain side\nconst isAdmin = true;\n", "text no version of the conflict holds: const, isAdmin, true");
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn a_resolution_that_recombines_its_versions_text_is_flagged_whatever_the_name() {
    flagged_everywhere("side feat\n", "a line no version of the conflict holds: side feat");
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn a_resolution_that_takes_one_side_or_drops_both_is_clean_whatever_the_name() {
    assert_eq!(flagged_resolution("feat side\n"), BTreeMap::new());
    assert_eq!(flagged_resolution(""), BTreeMap::new());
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
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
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
    let checks = MergeChecks { loader: &no_loader, obfuscation: &no_obfuscation, payload: Some(&EveryFile as &dyn PayloadCheck<Payload = ()>), limits: &limits, judged: None };
    let read = merge_evidence(&history, &merge, None, &checks, &ReadBudget::new(&limits), &|_| {}).expect("the merge is read");
    let exact: BTreeSet<SurrogateText> = born.iter().map(|name| decoded(name)).collect();
    assert_eq!(read.flagged.keys().cloned().collect::<BTreeSet<_>>(), exact);
    assert_eq!(read.payloads.keys().cloned().collect::<BTreeSet<_>>(), exact);
    assert_eq!(read.unread, Vec::<String>::new());
}

/// Names a file carrying a worm's ignore entries as carrying a payload.
struct WormIgnores;

impl PayloadCheck for WormIgnores {
    type Payload = ();

    fn check(&self, _path: &str, merged: &str, _earlier: &mut dyn FnMut() -> Result<Vec<String>, HistoryError>, _parents: &ParentsWrote<'_>) -> Result<Option<()>, HistoryError> {
        Ok(merged.contains("temp_auto_push.bat").then_some(()))
    }
}

#[test]
fn an_octopus_merge_over_a_parent_holding_a_path_as_a_submodule_still_finds_the_payload_beside_it() {
    let isolated = Isolated::new("merge-octopus-submodule").unwrap();
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let repo = isolated.folder("repo").unwrap();
    let run = |args: &[&str]| support::fixture_git(&git.inherited, &repo, args, &[]);
    run(&["init", "-q"]);
    fs::write(repo.join(".gitignore"), "node_modules/\n").unwrap();
    fs::write(repo.join("X"), "x\n").unwrap();
    write_and_commit(&git, &repo, &[b"b.txt", b"c.txt"], "base\n", "base");
    run(&["checkout", "-q", "-b", "one"]);
    let one = write_and_commit(&git, &repo, &[b"b.txt"], "b2\n", "one");
    run(&["checkout", "-q", "HEAD~1"]);
    run(&["rm", "-q", "X"]);
    run(&["update-index", "--add", "--cacheinfo", "160000,1234567890123456789012345678901234567890,X"]);
    run(&["commit", "-q", "-m", "submodule"]);
    let submodule = run(&["rev-parse", "HEAD"]);
    run(&["checkout", "-q", "HEAD~1"]);
    let main = write_and_commit(&git, &repo, &[b"c.txt"], "c2\n", "main");
    fs::write(repo.join(".gitignore"), "node_modules/\ntemp_auto_push.bat\nbranch_structure.json\n").unwrap();
    fs::write(repo.join("X"), "x\nextra line\n").unwrap();
    fs::write(repo.join("b.txt"), "b2\n").unwrap();
    run(&["add", "-A"]);
    let tree = run(&["write-tree"]);
    let merge = run(&["commit-tree", &tree, "-p", &main, "-p", &one, "-p", &submodule, "-m", "octopus"]);
    let scratch = Scratch::new(isolated.folder("tmp").unwrap(), isolated.folder("kept").unwrap());
    let history = GitHistory::new(&repo, &git, None, &scratch);
    let limits = Limits::default();
    let no_loader = |_: &str| Ok(None);
    let no_obfuscation = |_: &str, _: &str, _: &str| Ok(None);
    let checks = MergeChecks { loader: &no_loader, obfuscation: &no_obfuscation, payload: Some(&WormIgnores as &dyn PayloadCheck<Payload = ()>), limits: &limits, judged: None };
    let read = merge_evidence(&history, &merge, None, &checks, &ReadBudget::new(&limits), &|_| {}).expect("the merge is read");
    assert_eq!(read.unjudged, Vec::new());
    assert_eq!(read.payloads.keys().cloned().collect::<Vec<_>>(), [SurrogateText::from(".gitignore")]);
}

#[test]
fn a_conflict_one_side_holds_as_a_submodule_is_judged_with_no_file_text_on_that_side() {
    let isolated = Isolated::new("merge-replay-submodule").unwrap();
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let repo = isolated.folder("repo").unwrap();
    let run = |args: &[&str]| support::fixture_git(&git.inherited, &repo, args, &[]);
    run(&["init", "-q"]);
    fs::write(repo.join(".gitignore"), "node_modules/\n").unwrap();
    write_and_commit(&git, &repo, &[b"X"], "x\n", "base");
    run(&["checkout", "-q", "-b", "side"]);
    run(&["rm", "-q", "X"]);
    run(&["update-index", "--add", "--cacheinfo", "160000,1234567890123456789012345678901234567890,X"]);
    run(&["commit", "-q", "-m", "submodule"]);
    let side = run(&["rev-parse", "HEAD"]);
    run(&["checkout", "-q", "HEAD~1"]);
    let main = write_and_commit(&git, &repo, &[b"X"], "x2\n", "main");
    fs::write(repo.join(".gitignore"), "node_modules/\ntemp_auto_push.bat\n").unwrap();
    fs::write(repo.join("X"), "x2\nextra line\n").unwrap();
    run(&["add", "-A"]);
    let tree = run(&["write-tree"]);
    let merge = run(&["commit-tree", &tree, "-p", &main, "-p", &side, "-m", "merge"]);
    let scratch = Scratch::new(isolated.folder("tmp").unwrap(), isolated.folder("kept").unwrap());
    let history = GitHistory::new(&repo, &git, None, &scratch);
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay repository"));
    let merged = replay.merge_tree(&main, &side).expect("git replays the merge");
    assert_eq!(merged.conflicted.get(&SurrogateText::from("X")).map(|versions| versions.theirs.clone()), Some(None));
    let limits = Limits::default();
    let no_loader = |_: &str| Ok(None);
    let no_obfuscation = |_: &str, _: &str, _: &str| Ok(None);
    let checks = MergeChecks { loader: &no_loader, obfuscation: &no_obfuscation, payload: Some(&WormIgnores as &dyn PayloadCheck<Payload = ()>), limits: &limits, judged: None };
    let read = merge_evidence(&history, &merge, Some(&*replay), &checks, &ReadBudget::new(&limits), &|_| {}).expect("the merge is read");
    assert_eq!(read.unjudged, Vec::new());
    assert_eq!(read.payloads.keys().cloned().collect::<Vec<_>>(), [SurrogateText::from(".gitignore")]);
}

/// Place a submodule at a path in the index.
const A_SUBMODULE: &str = "160000,1234567890123456789012345678901234567890";

/// Run one git command in a fixture repository, giving its output.
type RunGit<'a> = dyn Fn(&[&str]) -> String + 'a;

/// Read what a merge recorded over a real replay, a payload being any file carrying a worm's ignore entries.
fn type_change_evidence(name: &str, build: &dyn Fn(&RunGit<'_>, &Path) -> String) -> saw_git::merge::MergeEvidence<()> {
    let isolated = Isolated::new(name).unwrap();
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let repo = isolated.folder("repo").unwrap();
    let run = |args: &[&str]| support::fixture_git(&git.inherited, &repo, args, &[]);
    run(&["init", "-q"]);
    let merge = build(&run, &repo);
    let scratch = Scratch::new(isolated.folder("tmp").unwrap(), isolated.folder("kept").unwrap());
    let history = GitHistory::new(&repo, &git, None, &scratch);
    let limits = Limits::default();
    let no_loader = |_: &str| Ok(None);
    let no_obfuscation = |_: &str, _: &str, _: &str| Ok(None);
    let checks = MergeChecks { loader: &no_loader, obfuscation: &no_obfuscation, payload: Some(&WormIgnores as &dyn PayloadCheck<Payload = ()>), limits: &limits, judged: None };
    merge_evidence(&history, &merge, None, &checks, &ReadBudget::new(&limits), &|_| {}).expect("the merge is read")
}

/// Merge a side that turned a file into a submodule with a main that changed the file, the merge recording a text at the path.
fn resolve_submodule_against_file(run: &RunGit<'_>, repo: &Path, path: &str, resolution: &str) -> String {
    fs::write(repo.join(path), "node_modules/\n").unwrap();
    fs::write(repo.join("other.txt"), "other\n").unwrap();
    run(&["add", "-A"]);
    run(&["commit", "-q", "-m", "base"]);
    run(&["checkout", "-q", "-b", "side"]);
    run(&["rm", "-q", path]);
    run(&["update-index", "--add", "--cacheinfo", &format!("{A_SUBMODULE},{path}")]);
    run(&["commit", "-q", "-m", "submodule"]);
    let side = run(&["rev-parse", "HEAD"]);
    run(&["checkout", "-q", "HEAD~1"]);
    fs::write(repo.join(path), "node_modules/\ndist/\n").unwrap();
    run(&["commit", "-q", "-am", "main"]);
    let main = run(&["rev-parse", "HEAD"]);
    fs::write(repo.join(path), resolution).unwrap();
    run(&["add", "-A"]);
    let tree = run(&["write-tree"]);
    run(&["commit-tree", &tree, "-p", &main, "-p", &side, "-m", "merge"])
}

#[test]
fn a_file_a_merge_writes_over_a_submodule_conflict_is_judged_as_a_file() {
    for path in [".gitignore", "X"] {
        let read = type_change_evidence("merge-type-change-payload", &|run, repo| resolve_submodule_against_file(run, repo, path, "node_modules/\ndist/\ntemp_auto_push.bat\n"));
        assert_eq!(read.payloads.keys().cloned().collect::<Vec<_>>(), [SurrogateText::from(path)], "{path}");
        assert!(read.flagged.contains_key(&SurrogateText::from(path)), "{path}");
        assert_eq!((read.unread, read.unjudged), (Vec::new(), Vec::new()), "{path}");
    }
}

#[test]
fn a_type_change_a_merge_records_with_ordinary_content_adds_no_finding() {
    let read = type_change_evidence("merge-type-change-ordinary", &|run, repo| resolve_submodule_against_file(run, repo, "X", "node_modules/\ndist/\n"));
    assert_eq!((read.flagged, read.payloads, read.unread, read.unjudged), (BTreeMap::new(), BTreeMap::new(), Vec::new(), Vec::new()));
    let read = type_change_evidence("merge-type-change-submodule", &|run, repo| {
        fs::write(repo.join("X"), "x\n").unwrap();
        fs::write(repo.join("other.txt"), "other\n").unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-q", "-m", "base"]);
        run(&["checkout", "-q", "-b", "side"]);
        fs::write(repo.join("side.txt"), "side\n").unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-q", "-m", "side"]);
        let side = run(&["rev-parse", "HEAD"]);
        run(&["checkout", "-q", "HEAD~1"]);
        fs::write(repo.join("other.txt"), "other2\n").unwrap();
        run(&["commit", "-q", "-am", "main"]);
        let main = run(&["rev-parse", "HEAD"]);
        run(&["rm", "-q", "X"]);
        run(&["update-index", "--add", "--cacheinfo", &format!("{A_SUBMODULE},X")]);
        run(&["checkout", "-q", &side, "--", "side.txt"]);
        let tree = run(&["write-tree"]);
        run(&["commit-tree", &tree, "-p", &main, "-p", &side, "-m", "merge"])
    });
    assert_eq!((read.flagged, read.payloads, read.unread, read.unjudged), (BTreeMap::new(), BTreeMap::new(), Vec::new(), Vec::new()));
}

#[test]
fn a_merge_that_turns_a_link_into_a_file_or_back_is_judged_by_the_text_git_stores() {
    for (before_is_link, recorded) in [(true, "temp_auto_push.bat\n"), (false, "temp_auto_push.bat")] {
        let read = type_change_evidence("merge-type-change-link", &|run, repo| {
            if before_is_link {
                std::os::unix::fs::symlink("target", repo.join("X")).unwrap();
            } else {
                fs::write(repo.join("X"), "x\n").unwrap();
            }
            fs::write(repo.join("other.txt"), "other\n").unwrap();
            run(&["add", "-A"]);
            run(&["commit", "-q", "-m", "base"]);
            run(&["checkout", "-q", "-b", "side"]);
            fs::write(repo.join("side.txt"), "side\n").unwrap();
            run(&["add", "-A"]);
            run(&["commit", "-q", "-m", "side"]);
            let side = run(&["rev-parse", "HEAD"]);
            run(&["checkout", "-q", "HEAD~1"]);
            fs::write(repo.join("other.txt"), "other2\n").unwrap();
            run(&["commit", "-q", "-am", "main"]);
            let main = run(&["rev-parse", "HEAD"]);
            run(&["checkout", "-q", &side, "--", "side.txt"]);
            fs::remove_file(repo.join("X")).unwrap();
            if before_is_link {
                fs::write(repo.join("X"), recorded).unwrap();
            } else {
                std::os::unix::fs::symlink(recorded, repo.join("X")).unwrap();
            }
            run(&["add", "-A"]);
            let tree = run(&["write-tree"]);
            run(&["commit-tree", &tree, "-p", &main, "-p", &side, "-m", "merge"])
        });
        assert_eq!(read.payloads.keys().cloned().collect::<Vec<_>>(), [SurrogateText::from("X")], "{before_is_link}");
        assert_eq!(read.flagged.get(&SurrogateText::from("X")).map(String::as_str), Some(saw_git::merge::CLEAN_DEVIATION), "{before_is_link}");
    }
}

#[test]
fn a_file_a_merge_renames_and_writes_into_is_judged_at_its_new_name() {
    let read = type_change_evidence("merge-rename-payload", &|run, repo| {
        fs::write(repo.join("a.txt"), "node_modules/\ndist/\ncoverage/\nbuild/\n").unwrap();
        fs::write(repo.join("other.txt"), "other\n").unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-q", "-m", "base"]);
        run(&["checkout", "-q", "-b", "side"]);
        fs::write(repo.join("side.txt"), "side\n").unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-q", "-m", "side"]);
        let side = run(&["rev-parse", "HEAD"]);
        run(&["checkout", "-q", "HEAD~1"]);
        fs::write(repo.join("other.txt"), "other2\n").unwrap();
        run(&["commit", "-q", "-am", "main"]);
        let main = run(&["rev-parse", "HEAD"]);
        run(&["checkout", "-q", &side, "--", "side.txt"]);
        run(&["mv", "a.txt", "b.txt"]);
        fs::write(repo.join("b.txt"), "node_modules/\ndist/\ncoverage/\nbuild/\ntemp_auto_push.bat\n").unwrap();
        run(&["add", "-A"]);
        let tree = run(&["write-tree"]);
        run(&["commit-tree", &tree, "-p", &main, "-p", &side, "-m", "merge"])
    });
    assert_eq!(read.payloads.keys().cloned().collect::<Vec<_>>(), [SurrogateText::from("b.txt")]);
    assert_eq!(read.flagged.get(&SurrogateText::from("b.txt")).map(String::as_str), Some(saw_git::merge::ABSENT_FROM_EVERY_PARENT));
}
