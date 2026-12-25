//! A fix cleans two names a disk may hold as one each by its own content, in the branch and in the folder.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::payload_repository::{git, repository, saw};

const FIX_BRANCH: &str = "security/auto-clean-main";
const TASKS: &str = ".vscode/tasks.json";
const TASKS_IN_CAPITALS: &str = ".VSCODE/tasks.json";
const FILE: &str = "100644";
const LINK: &str = "120000";

/// Build from pieces a task that runs a font file on opening the folder.
fn payload_task() -> String {
    let run = ["node ./public/fonts/fa-solid-", "400.woff2"].concat();
    let when = ["folder", "Open"].concat();
    format!(r#"{{"version": "2.0.0", "tasks": [{{"label": "x", "type": "shell", "command": "{run}", "runOptions": {{"runOn": "{when}"}}}}]}}"#)
}

/// Make a repository that tracks these files under exactly these names, checked out in this order.
fn tracking(sandbox: &Isolated, files: &[(&str, &str)]) -> PathBuf {
    tracking_entries(sandbox, &files.iter().map(|(path, content)| (FILE, *path, *content)).collect::<Vec<_>>())
}

/// Make a repository that tracks these files and links, each with its mode.
fn tracking_entries(sandbox: &Isolated, entries: &[(&str, &str, &str)]) -> PathBuf {
    let repo = repository(sandbox);
    for (mode, path, content) in entries {
        let written = sandbox.file("content", content.as_bytes()).unwrap();
        let object = git(sandbox, &repo, &["hash-object", "-w", "--no-filters", &written.display().to_string()]);
        git(sandbox, &repo, &["-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", &format!("{mode},{object},{path}")]);
    }
    git(sandbox, &repo, &["commit", "-q", "-m", "files"]);
    git(sandbox, &repo, &["reset", "-q", "--hard"]);
    repo
}

/// Name each file the fix's branch stores.
fn in_the_branch(sandbox: &Isolated, repo: &Path) -> Vec<String> {
    git(sandbox, repo, &["ls-tree", "-r", "--name-only", FIX_BRANCH]).lines().map(str::to_string).collect()
}

/// Tell whether a file in the folder holds the task.
fn holds_the_task(repo: &Path) -> bool {
    [TASKS_IN_CAPITALS, TASKS].iter().any(|path| fs::read_to_string(repo.join(path)).is_ok_and(|text| text.contains(&payload_task())))
}

#[test]
fn a_payload_is_taken_out_of_the_folder_under_whichever_name_the_disk_shows() {
    let sandbox = Isolated::new("fix-one-place-payload").unwrap();
    let repo = tracking(&sandbox, &[(TASKS_IN_CAPITALS, "{}\n"), (TASKS, &payload_task())]);
    assert!(holds_the_task(&repo));
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(!holds_the_task(&repo), "{said}");
    assert_eq!(in_the_branch(&sandbox, &repo), [TASKS_IN_CAPITALS, "index.js"], "{said}");
}

#[test]
fn a_lockfile_under_a_folder_spelled_two_ways_is_removed_with_a_payload() {
    let sandbox = Isolated::new("fix-one-place-lockfile").unwrap();
    let files = [(TASKS, payload_task()), ("Web/a.txt", "yours\n".to_string()), ("web/package-lock.json", "{\"lockfileVersion\": 3}\n".to_string())];
    let repo = tracking(&sandbox, &files.each_ref().map(|(path, content)| (*path, content.as_str())));
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(!repo.join("web/package-lock.json").exists() && repo.join("Web/a.txt").exists(), "{said}");
    assert_eq!(in_the_branch(&sandbox, &repo), ["Web/a.txt", "index.js"], "{said}");
}

#[test]
fn a_payload_git_writes_with_other_line_endings_is_taken_out_of_the_folder() {
    let sandbox = Isolated::new("fix-one-place-endings").unwrap();
    let payload = payload_task() + "\n";
    let repo = tracking(&sandbox, &[(".gitattributes", "*.json text eol=crlf\n"), (TASKS_IN_CAPITALS, "{}\n"), (TASKS, &payload)]);
    assert!(holds_the_task(&repo));
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(!holds_the_task(&repo), "{said}");
}

#[test]
fn a_payload_that_took_the_place_of_a_link_is_taken_out_of_the_folder() {
    let sandbox = Isolated::new("fix-one-place-link").unwrap();
    let repo = tracking_entries(&sandbox, &[(LINK, ".vscode/Tasks.json", "elsewhere.json"), (FILE, TASKS, &payload_task())]);
    assert!(holds_the_task(&repo));
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(!holds_the_task(&repo), "{said}");
}

#[test]
fn a_payload_whose_text_git_rewrote_at_checkout_is_taken_out_of_the_folder() {
    let rewritten = [("*.json ident\n", format!("// $Id$\n{}\n", payload_task())), ("*.json text eol=crlf\n", format!("// one\r\n{}\n", payload_task()))];
    for (at, (attributes, stored)) in rewritten.iter().enumerate() {
        let sandbox = Isolated::new(&format!("fix-one-place-rewritten-{at}")).unwrap();
        let repo = tracking(&sandbox, &[(".gitattributes", attributes), (TASKS_IN_CAPITALS, "{}\n"), (TASKS, stored)]);
        assert!(holds_the_task(&repo), "{attributes}");
        assert_ne!(&fs::read_to_string(repo.join(TASKS)).unwrap(), stored, "git rewrote the text at checkout");
        let said = saw(&sandbox, &repo, &["fix", "."], None).said();
        assert!(!holds_the_task(&repo), "{attributes}: {said}");
    }
}

#[test]
fn your_own_file_whose_name_differs_from_a_lockfile_by_letter_case_is_kept() {
    let sandbox = Isolated::new("fix-one-place-own-file").unwrap();
    let repo = tracking(&sandbox, &[(TASKS, &payload_task()), ("package-lock.json", "{\"lockfileVersion\": 3}\n"), ("Package-lock.json", "yours\n")]);
    fs::remove_file(repo.join("Package-lock.json")).unwrap();
    fs::write(repo.join("Package-lock.json"), "your edit\n").unwrap();
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(!holds_the_task(&repo), "{said}");
    assert_eq!(fs::read_to_string(repo.join("Package-lock.json")).unwrap(), "your edit\n", "{said}");
    let two_names_are_one_file = repo.join("PACKAGE-LOCK.JSON").exists();
    assert_ne!(said.contains("removed the lockfile"), two_names_are_one_file, "{said}");
}

#[test]
fn a_setting_of_yours_is_kept_beside_a_task_only_git_holds() {
    let sandbox = Isolated::new("fix-one-place-setting").unwrap();
    let repo = tracking(&sandbox, &[(".vscode/Tasks.json", "{}\n"), (TASKS, &payload_task())]);
    fs::remove_file(repo.join(TASKS)).unwrap();
    fs::write(repo.join(".vscode/Tasks.json"), "{}\n").unwrap();
    let yours = "{\n  \"editor.tabSize\": 4,\n  \"task.allowAutomaticTasks\": \"on\"\n}\n";
    fs::write(repo.join(".vscode/settings.json"), yours).unwrap();
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert_eq!(fs::read_to_string(repo.join(".vscode/settings.json")).unwrap(), yours, "{said}");
    assert!(!in_the_branch(&sandbox, &repo).contains(&TASKS.to_string()), "{said}");
}

const BIG: &str = "{\"name\":\"big\"}";
const SMALL: &str = "{\"name\":\"small\"}";

/// Make a repository that tracks `Package.json` and `package.json` with different text beside a payload,
/// None on a disk that keeps the two names apart.
fn two_manifests_in_one_place(sandbox: &Isolated) -> Option<PathBuf> {
    let repo = tracking(sandbox, &[("Package.json", &format!("{BIG}\n")), ("package.json", &format!("{SMALL}\n")), (TASKS, &payload_task())]);
    git(sandbox, &repo, &["config", "user.name", "t"]);
    git(sandbox, &repo, &["config", "user.email", "t@example.invalid"]);
    fs::metadata(repo.join("PACKAGE.JSON")).is_ok().then_some(repo)
}

/// Name each branch saw saved uncommitted work on.
fn saved_work_branches(sandbox: &Isolated, repo: &Path) -> Vec<String> {
    git(sandbox, repo, &["for-each-ref", "--format=%(refname:short)", "refs/heads/saw/"]).lines().map(str::to_string).collect()
}

#[test]
fn the_branch_that_saves_your_work_leaves_out_the_text_another_name_shows_in_its_place() {
    let sandbox = Isolated::new("fix-saves-no-other-names-text").unwrap();
    let Some(repo) = two_manifests_in_one_place(&sandbox) else { return };
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(!holds_the_task(&repo), "{said}");
    for branch in saved_work_branches(&sandbox, &repo) {
        assert_eq!(git(&sandbox, &repo, &["show", &format!("{branch}:Package.json")]), BIG, "{branch}: {said}");
        assert_eq!(git(&sandbox, &repo, &["show", &format!("{branch}:package.json")]), SMALL, "{branch}: {said}");
    }
}

#[test]
fn an_edit_you_made_to_the_file_the_disk_shows_is_still_saved() {
    let sandbox = Isolated::new("fix-saves-your-edit-in-one-place").unwrap();
    let Some(repo) = two_manifests_in_one_place(&sandbox) else { return };
    let mine = "{\"name\":\"mine\"}";
    fs::write(repo.join("package.json"), format!("{mine}\n")).unwrap();
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    let saved = saved_work_branches(&sandbox, &repo);
    let holds_mine = |branch: &String| ["Package.json", "package.json"].iter().any(|name| git(&sandbox, &repo, &["show", &format!("{branch}:{name}")]) == mine);
    assert!(saved.iter().any(holds_mine), "{saved:?}: {said}");
}
