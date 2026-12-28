//! Tests for reading what a push sends: git's ref lines, the versions new work adds, what a pushed
//! ref serves, the history a remote is not shown to hold, and the remote a URL belongs to.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};

use saw_git::pushed::{PushUpdate, Role, ToolFolders, history_entries, introduced, pushing_repository, read_push_updates, remote_for_url};
use saw_git::{Folders, Git};

mod support;
use saw_platform::sandbox::Isolated;

/// No folder a tool reads by name.
const NO_TOOLS: ToolFolders = ToolFolders { is_one: |_| false, reads: |_, _| false, reads_anywhere: |_| false };
const ABSENT: &str = "0000000000000000000000000000000000000000";

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn make(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[]).trim().to_string()
}

fn new_repo(isolated: &Isolated, git: &Git, name: &str) -> PathBuf {
    let repo = isolated.folder(name).unwrap();
    make(git, &repo, &["init", "-q", "-b", "main"]);
    make(git, &repo, &["config", "user.email", "t@example.invalid"]);
    make(git, &repo, &["config", "user.name", "t"]);
    repo
}

fn commit(git: &Git, repo: &Path, files: &[(&str, &str)]) -> String {
    for (rel, text) in files {
        fs::create_dir_all(repo.join(rel).parent().unwrap()).unwrap();
        fs::write(repo.join(rel), text).unwrap();
    }
    make(git, repo, &["add", "-A"]);
    make(git, repo, &["commit", "-q", "-m", "work"]);
    make(git, repo, &["rev-parse", "HEAD"])
}

fn update(local_oid: &str, remote_oid: &str) -> PushUpdate {
    PushUpdate { local_ref: "refs/heads/main".into(), local_oid: local_oid.into(), remote_ref: "refs/heads/main".into(), remote_oid: remote_oid.into() }
}

fn paths(entries: &[saw_git::pushed::Introduced], role: Role) -> Vec<String> {
    entries.iter().filter(|entry| entry.role == role).map(|entry| entry.path.with_surrogates_replaced()).collect()
}

#[test]
fn ref_lines_in_gits_form_are_read_and_any_other_line_is_refused() {
    let id = "a".repeat(40);
    let long = "b".repeat(64);
    let read = read_push_updates(&format!("refs/heads/main {id} refs/heads/main {ABSENT}\n\nrefs/tags/v1 {long} refs/tags/v1 {long}\n")).unwrap();
    assert_eq!(read.len(), 2);
    assert!(read[0].publishes());
    assert!(!read[1].publishes(), "an unchanged ref sends nothing");
    assert!(!update(ABSENT, &id).publishes(), "a deletion sends nothing");
    assert_eq!(read_push_updates("refs/heads/main HEAD refs/heads/main HEAD\n"), None);
    assert_eq!(read_push_updates(&format!("refs/heads/main {id} refs/heads/main\n")), None);
    assert_eq!(read_push_updates(&format!("refs/heads/main {} refs/heads/main {ABSENT}\n", id.to_uppercase())), None);
}

#[test]
fn a_role_kept_for_later_is_history_or_new_work_and_comes_back_as_an_earlier_one() {
    assert_eq!(Role::Served.kept(), Role::NewWork);
    assert_eq!(Role::EarlierHistory.kept(), Role::History);
    assert_eq!(Role::earlier("history"), Role::EarlierHistory);
    assert_eq!(Role::earlier("earlier history"), Role::EarlierHistory);
    assert_eq!(Role::earlier("served"), Role::EarlierWork);
    assert_eq!(Role::earlier("anything"), Role::EarlierWork);
}

#[test]
fn new_work_over_what_the_remote_holds_names_only_what_it_adds_and_serves() {
    let isolated = Isolated::new("pushed-new-work").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git, "repo");
    let held = commit(&git, &repo, &[("old.js", "1\n")]);
    let tip = commit(&git, &repo, &[("new.js", "2\n"), ("old.js", "changed\n")]);
    let scope = introduced(&git, None, &repo, &[update(&tip, &held)], None, NO_TOOLS, 100).unwrap();
    assert_eq!(paths(&scope.entries, Role::Served), vec!["new.js", "old.js"], "what the ref serves beyond what the remote holds");
    assert!(paths(&scope.entries, Role::NewWork).is_empty(), "with no remote named the commits are listed later");
    assert!(scope.complete);
    assert_eq!(scope.history_role, Role::NewWork, "with no remote named every commit is read as this push's own");
    assert_eq!(scope.history.len(), 1);
}

#[test]
fn a_branch_the_remote_never_held_serves_its_whole_tree() {
    let isolated = Isolated::new("pushed-new-branch").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git, "repo");
    commit(&git, &repo, &[("first.js", "1\n")]);
    let tip = commit(&git, &repo, &[("second.js", "2\n")]);
    let scope = introduced(&git, None, &repo, &[update(&tip, ABSENT)], None, NO_TOOLS, 100).unwrap();
    let mut served = paths(&scope.entries, Role::Served);
    served.sort();
    assert_eq!(served, vec!["first.js", "second.js"]);
    let listed = history_entries(&git, None, &repo, &scope.history, Role::History, NO_TOOLS, 100).unwrap();
    let mut history = paths(&listed.entries, Role::History);
    history.sort();
    assert_eq!(history, vec!["first.js", "second.js"]);
}

#[test]
fn an_object_the_repository_does_not_hold_leaves_the_push_unread() {
    let isolated = Isolated::new("pushed-missing").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git, "repo");
    commit(&git, &repo, &[("a.js", "1\n")]);
    assert!(introduced(&git, None, &repo, &[update(&"1".repeat(40), ABSENT)], None, NO_TOOLS, 100).is_none());
}

#[test]
fn a_tracked_remote_splits_this_pushs_work_from_history_it_already_holds() {
    let isolated = Isolated::new("pushed-believed").unwrap();
    let git = git_in(&isolated);
    let origin = isolated.folder("origin.git").unwrap();
    make(&git, &origin, &["init", "-q", "--bare", "-b", "main"]);
    let repo = new_repo(&isolated, &git, "repo");
    make(&git, &repo, &["remote", "add", "origin", origin.to_str().unwrap()]);
    commit(&git, &repo, &[("old.js", "1\n")]);
    make(&git, &repo, &["push", "-q", "origin", "main"]);
    make(&git, &repo, &["switch", "-q", "-c", "feature"]);
    let tip = commit(&git, &repo, &[("feature.js", "2\n")]);
    let feature = PushUpdate { local_ref: "refs/heads/feature".into(), local_oid: tip.clone(), remote_ref: "refs/heads/feature".into(), remote_oid: ABSENT.into() };
    let scope = introduced(&git, None, &repo, &[feature], Some("origin"), NO_TOOLS, 100).unwrap();
    assert_eq!(paths(&scope.entries, Role::NewWork), vec!["feature.js"]);
    assert_eq!(scope.history_role, Role::History);
    assert_eq!(scope.history.len(), 1, "the older commit is carried as history, not as this push's work");
    assert_eq!(paths(&scope.entries, Role::Served), vec!["old.js"], "a version new work adds is listed once");
    assert_eq!(remote_for_url(&git, None, &repo, &format!("file://{}/", origin.display())).as_deref(), Some("origin"));
    assert_eq!(remote_for_url(&git, None, &repo, "/elsewhere.git"), None);
    let found = pushing_repository(&git, None, &repo).unwrap();
    assert_eq!(found.top.as_deref().map(|top| top.canonicalize().unwrap()), Some(repo.canonicalize().unwrap()));
}

#[test]
fn each_commit_names_the_files_its_links_give_anew() {
    let isolated = Isolated::new("pushed-through-links").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git, "repo");
    let tools = ToolFolders { is_one: |folder| folder == ".tool", reads: |_, name| name == "tasks", reads_anywhere: |_| false };
    let link = |target: &str, at: &str| {
        _ = fs::remove_file(repo.join(at));
        fs::create_dir_all(repo.join(at).parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, repo.join(at)).unwrap();
    };
    let mut given = Vec::new();
    let mut step = |label: &str, files: &[(&str, &str)]| {
        let made = commit(&git, &repo, files);
        let before = make(&git, &repo, &["log", "-1", "--format=%P"]);
        let commits = [(made, before.split_whitespace().map(String::from).collect())];
        let listed = history_entries(&git, None, &repo, &commits, Role::History, tools, 100).unwrap();
        let changed: Vec<String> = make(&git, &repo, &["-c", "core.quotepath=off", "show", "--first-parent", "--name-only", "--format=", "HEAD"]).lines().map(String::from).collect();
        let mut names: Vec<String> = paths(&listed.entries, Role::History).into_iter().filter(|path| !changed.contains(path)).collect();
        names.sort();
        given.push((label.to_string(), names.join(" ")));
    };
    link("../a/file", "links/one");
    link("../links/one", "links/two");
    link("../here/file", "links/middle");
    link("../gone/../a/file", "links/out");
    link("b", "app/.tool");
    link("a", "here");
    step("links alone", &[("app/b/other", "1\n")]);
    step("the file they lead to", &[("a/file", "1\n")]);
    step("another file", &[("c/unrelated", "1\n")]);
    step("a folder led into and out of", &[("gone/keep", "1\n")]);
    step("a file a tool reads", &[("app/b/tasks", "1\n"), ("app/b/more", "1\n")]);
    link("c", "here");
    step("a link on the way", &[("c/file", "2\n")]);
    step("the file again", &[("a/file", "3\n")]);
    let expected = [
        ("links alone", ""),
        ("the file they lead to", "links/middle links/one links/out links/two"),
        ("another file", ""),
        ("a folder led into and out of", "links/out"),
        ("a file a tool reads", "app/.tool/tasks"),
        ("a link on the way", "links/middle"),
        ("the file again", "links/one links/out links/two"),
    ];
    assert_eq!(given, expected.map(|(label, names)| (label.to_string(), names.to_string())));
}
