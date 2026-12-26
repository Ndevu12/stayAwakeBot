//! Tests that a fix repairs the file a linked tool folder leads to and leaves the link.

#![cfg(unix)]

mod support;

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::linked_tool_folder::{CLEAN_TASKS, committed, linked, payload_agent_settings, payload_tasks, scanned, written};
use support::payload_repository::{git, repository, repository_named, saw};

const FIX_BRANCH: &str = "security/auto-clean-main";
const NOT_CLEAN: &str = "your checkout is not clean — 1 confirmed file(s) are still in it";
const LEFT_BEHIND_A_LINK: &str = "left for you to check, because it is reached through a link: .vscode/tasks.json";

/// Make a repository with one clean commit in a sandbox whose operator has a name for commits.
fn sandboxed(name: &str) -> (Isolated, PathBuf) {
    let sandbox = Isolated::new(name).unwrap();
    let repo = repository(&sandbox);
    with_an_operator(&sandbox, &repo);
    (sandbox, repo)
}

/// Give the repository's operator a name for commits.
fn with_an_operator(sandbox: &Isolated, repo: &Path) {
    git(sandbox, repo, &["config", "user.name", "Operator"]);
    git(sandbox, repo, &["config", "user.email", "operator@example.invalid"]);
}

/// Give what a fix of the repository says.
fn fixed(sandbox: &Isolated, repo: &Path) -> String {
    saw(sandbox, repo, &["fix", "."], None).said()
}

/// List the files the fix branch changes, each with how.
fn changed_on_the_branch(sandbox: &Isolated, repo: &Path) -> String {
    git(sandbox, repo, &["diff", "--name-status", "main", FIX_BRANCH])
}

/// Give the outcome of a scan of the fix branch, in a new clone whose folder has the repository's name.
fn scanned_branch(sandbox: &Isolated, repo: &Path) -> String {
    let clone = repo.with_file_name("clones").join(repo.file_name().unwrap());
    git(sandbox, repo, &["clone", "-q", "-b", FIX_BRANCH, ".", clone.to_str().unwrap()]);
    scanned(sandbox, &clone).0
}

/// Check that a fix names a file `main` still stores and makes no claim that `main` is free of it.
fn assert_left_on_main(said: &str, file: &str) {
    let entry = format!("• {file}  (behind-a-link)\n        'main' still stores this file.");
    assert!(said.contains(&entry) && said.contains("It is opened as .vscode/tasks.json, through a link in your checkout."), "{said}");
    for claim in ["no longer carries it", "update from 'main'", "'main' is clean", "'main' already clean", "'main' has no confirmed finding"] {
        assert!(!said.contains(claim), "{claim}: {said}");
    }
}

#[test]
fn the_payload_behind_a_linked_folder_is_removed_and_the_link_stays() {
    let (sandbox, repo) = sandboxed("fix-linked-folder");
    written(&repo, "tools/e/tasks.json", &payload_tasks());
    linked(&repo, "tools/e", ".vscode");
    committed(&sandbox, &repo);
    let said = fixed(&sandbox, &repo);
    assert!(said.contains("prepared 1 change(s)") && said.contains("removed 1 confirmed file(s) from your checkout"), "{said}");
    assert!(said.contains("changed behind a link: tools/e/tasks.json (opened as .vscode/tasks.json)"), "{said}");
    assert!(!repo.join("tools/e/tasks.json").exists() && repo.join(".vscode").is_symlink());
    assert_eq!(changed_on_the_branch(&sandbox, &repo), "D\ttools/e/tasks.json");
    assert_eq!((scanned(&sandbox, &repo).0.as_str(), scanned_branch(&sandbox, &repo).as_str()), ("clean", "clean"));
}

#[test]
fn an_ordinary_payload_and_one_behind_two_links_are_removed_together() {
    let (sandbox, repo) = sandboxed("fix-linked-folder-beside");
    written(&repo, "tools/e/tasks.json", &payload_tasks());
    written(&repo, "app/.vscode/tasks.json", &payload_tasks());
    linked(&repo, "tools/e", ".vscode");
    linked(&repo, "../tools/e", "web/.vscode");
    committed(&sandbox, &repo);
    let said = fixed(&sandbox, &repo);
    assert!(said.contains("prepared 2 change(s)") && said.contains("removed 2 confirmed file(s) from your checkout"), "{said}");
    assert!(said.contains("tools/e/tasks.json (opened as .vscode/tasks.json and web/.vscode/tasks.json)"), "{said}");
    assert_eq!(changed_on_the_branch(&sandbox, &repo), "D\tapp/.vscode/tasks.json\nD\ttools/e/tasks.json");
    assert_eq!((scanned(&sandbox, &repo).0.as_str(), scanned_branch(&sandbox, &repo).as_str()), ("clean", "clean"));
}

#[test]
fn editor_settings_behind_a_linked_folder_lose_only_the_payload_line() {
    let (sandbox, repo) = sandboxed("fix-linked-settings");
    let line = ["\"task.allow", "AutomaticTasks\": \"on\""].concat();
    written(&repo, "tools/e/settings.json", &format!("{{\n  \"editor.tabSize\": 2,\n  {line}\n}}\n"));
    written(&repo, "tools/e/tasks.json", &payload_tasks());
    linked(&repo, "tools/e", ".vscode");
    committed(&sandbox, &repo);
    let said = fixed(&sandbox, &repo);
    let kept = fs::read_to_string(repo.join("tools/e/settings.json")).unwrap();
    assert!(kept.contains("editor.tabSize") && !kept.contains(&line), "{said}\n{kept}");
    assert_eq!(changed_on_the_branch(&sandbox, &repo), "M\ttools/e/settings.json\nD\ttools/e/tasks.json");
    assert_eq!((scanned(&sandbox, &repo).0.as_str(), scanned_branch(&sandbox, &repo).as_str()), ("clean", "clean"));
}

#[test]
fn a_staged_payload_behind_a_linked_folder_leaves_the_staged_changes() {
    let (sandbox, repo) = sandboxed("fix-linked-staged");
    written(&repo, "tools/e/tasks.json", CLEAN_TASKS);
    linked(&repo, "tools/e", ".vscode");
    committed(&sandbox, &repo);
    written(&repo, "tools/e/tasks.json", &payload_tasks());
    git(&sandbox, &repo, &["add", "-A"]);
    written(&repo, "tools/e/tasks.json", CLEAN_TASKS);
    let said = fixed(&sandbox, &repo);
    assert!(said.contains("took 1 confirmed file(s) out of your staged changes"), "{said}");
    assert_eq!(git(&sandbox, &repo, &["status", "--porcelain"]), "");
}

#[test]
fn linked_agent_settings_get_what_ordinary_ones_get() {
    let of = |name: &str, holds: &str, link: Option<&str>| {
        let (sandbox, repo) = sandboxed(name);
        written(&repo, &format!("{holds}/settings.json"), &payload_agent_settings());
        link.into_iter().for_each(|link| linked(&repo, holds, link));
        committed(&sandbox, &repo);
        let said = fixed(&sandbox, &repo);
        assert_eq!(fs::read_to_string(repo.join(holds).join("settings.json")).unwrap(), payload_agent_settings());
        said
    };
    let (ordinary, behind) = (of("fix-agent-settings", ".claude", None), of("fix-linked-agent-settings", "tools/a", Some(".claude")));
    for (said, path) in [(&ordinary, "• .claude/settings.json"), (&behind, "• tools/a/settings.json")] {
        assert!(said.contains("1 confirmed finding(s) need manual review") && said.contains(path) && said.contains(NOT_CLEAN), "{said}");
    }
    assert!(behind.contains("The file is opened as .claude/settings.json, through a link."), "{behind}");
}

#[test]
fn a_payload_behind_several_links_is_left_to_the_operator_by_name() {
    for (at, (file, links)) in [("tools/e/tasks.json", [("tools/e", "editor"), ("editor", ".vscode")]), ("tools/t.json", [("../t.json", "tools/e/tasks.json"), ("tools/e", ".vscode")])].into_iter().enumerate() {
        let (sandbox, repo) = sandboxed(&format!("fix-linked-chain-{at}"));
        written(&repo, file, &payload_tasks());
        links.into_iter().for_each(|(target, link)| linked(&repo, target, link));
        committed(&sandbox, &repo);
        let said = fixed(&sandbox, &repo);
        assert!(said.contains("• .vscode/tasks.json") && said.contains(NOT_CLEAN) && said.contains(LEFT_BEHIND_A_LINK), "{said}");
        assert_eq!(git(&sandbox, &repo, &["status", "--porcelain"]), "", "{file}");
    }
}

#[test]
fn a_file_the_allowlist_names_behind_a_linked_folder_is_left_to_the_operator_by_name() {
    let (sandbox, repo) = sandboxed("fix-linked-allowlisted");
    written(&repo, "tools/e/tasks.json", &payload_tasks());
    linked(&repo, "tools/e", ".vscode");
    committed(&sandbox, &repo);
    let config = repo.with_file_name("saw.yml");
    fs::write(&config, ["allowlist:\n  - signature: vscode-task-", "runs-font\n    path_glob: 'tools/e/*'\n"].concat()).unwrap();
    let said = saw(&sandbox, &repo, &["fix", "--config", config.to_str().unwrap(), "."], None).said();
    assert!(said.contains("• .vscode/tasks.json") && said.contains(NOT_CLEAN) && said.contains(LEFT_BEHIND_A_LINK), "{said}");
    assert!(repo.join("tools/e/tasks.json").exists());
    assert_eq!(git(&sandbox, &repo, &["status", "--porcelain"]), "");
}

#[test]
fn a_rule_that_accepts_something_else_at_the_file_behind_a_linked_folder_keeps_no_payload() {
    let runs_font = ["vscode-task-", "runs-font"].concat();
    let rules = ["  - signature: fake-font-fa-solid-400\n    path_glob: 'tools/e/*'\n".to_string(), format!("  - signature: {runs_font}\n    path_glob: 'tools/e/*'\n    evidence: 'something else'\n"), "  - path_glob: 'tools/e/*'\n".to_string()];
    for (at, rule) in rules.iter().enumerate() {
        let (sandbox, repo) = sandboxed(&format!("fix-linked-other-rule-{at}"));
        written(&repo, "tools/e/tasks.json", &payload_tasks());
        linked(&repo, "tools/e", ".vscode");
        committed(&sandbox, &repo);
        let config = repo.with_file_name("saw.yml");
        fs::write(&config, format!("allowlist:\n{rule}")).unwrap();
        let said = saw(&sandbox, &repo, &["fix", "--config", config.to_str().unwrap(), "."], None).said();
        assert!(!repo.join("tools/e/tasks.json").exists() && !said.contains(LEFT_BEHIND_A_LINK), "{rule}{said}");
        assert!(repo.join(".vscode").is_symlink());
    }
}

#[test]
fn a_file_git_does_not_track_behind_a_linked_folder_is_left_to_the_operator_by_name() {
    let (sandbox, repo) = sandboxed("fix-linked-untracked");
    written(&repo, ".gitignore", "tools/\n");
    written(&repo, "tools/e/tasks.json", &payload_tasks());
    linked(&repo, "tools/e", ".vscode");
    committed(&sandbox, &repo);
    let said = fixed(&sandbox, &repo);
    assert!(said.contains(NOT_CLEAN) && said.contains(LEFT_BEHIND_A_LINK), "{said}");
    assert!(repo.join("tools/e/tasks.json").exists());
}

#[test]
fn a_folder_outside_the_repository_is_left_and_the_checkout_not_called_clean() {
    let (sandbox, repo) = sandboxed("fix-linked-outside");
    let outside = repo.with_file_name("mine");
    written(&outside, "tasks.json", &payload_tasks());
    linked(&repo, "../mine", ".vscode");
    committed(&sandbox, &repo);
    let said = fixed(&sandbox, &repo);
    assert!(said.contains("• .vscode  (symlink-escapes-repo)") && !said.contains("your checkout is clean"), "{said}");
    assert_eq!(fs::read_to_string(outside.join("tasks.json")).unwrap(), payload_tasks());
    assert!(repo.join(".vscode").is_symlink());
}

#[test]
fn a_committed_tool_folder_swapped_for_a_link_leading_outside_is_named_and_left() {
    let (sandbox, repo) = sandboxed("fix-linked-swapped");
    written(&repo, ".vscode/tasks.json", &payload_tasks());
    committed(&sandbox, &repo);
    let outside = repo.with_file_name("mine");
    fs::rename(repo.join(".vscode"), &outside).unwrap();
    linked(&repo, "../mine", ".vscode");
    let said = fixed(&sandbox, &repo);
    assert!(said.contains(NOT_CLEAN) && said.contains(LEFT_BEHIND_A_LINK), "{said}");
    assert_eq!(fs::read_to_string(outside.join("tasks.json")).unwrap(), payload_tasks());
}

#[test]
fn a_link_by_the_name_of_the_repository_folder_is_repaired_on_the_branch() {
    for (at, name) in ["repo".to_string(), "n".repeat(255), ".vscode".to_string()].into_iter().enumerate() {
        let sandbox = Isolated::new(&format!("fix-linked-by-name-{at}")).unwrap();
        let repo = repository_named(&sandbox, OsStr::new(&name));
        with_an_operator(&sandbox, &repo);
        written(&repo, "tools/e/tasks.json", &payload_tasks());
        linked(&repo, &format!("../{name}/tools/e"), ".vscode");
        committed(&sandbox, &repo);
        let said = fixed(&sandbox, &repo);
        assert!(said.contains("prepared 1 change(s)") && !said.contains("no longer carries it"), "{said}");
        assert_eq!(changed_on_the_branch(&sandbox, &repo), "D\ttools/e/tasks.json");
        assert_eq!((scanned(&sandbox, &repo).0.as_str(), scanned_branch(&sandbox, &repo).as_str()), ("clean", "clean"));
    }
}

#[test]
fn a_link_by_the_name_of_the_repository_folder_is_repaired_beside_an_ordinary_payload() {
    let (sandbox, repo) = sandboxed("fix-linked-by-name-beside");
    written(&repo, "tools/e/tasks.json", &payload_tasks());
    written(&repo, "app/.vscode/tasks.json", &payload_tasks());
    linked(&repo, "../repo/tools/e", ".vscode");
    committed(&sandbox, &repo);
    let said = fixed(&sandbox, &repo);
    assert!(said.contains("prepared 2 change(s)"), "{said}");
    assert_eq!(changed_on_the_branch(&sandbox, &repo), "D\tapp/.vscode/tasks.json\nD\ttools/e/tasks.json");
    assert_eq!((scanned(&sandbox, &repo).0.as_str(), scanned_branch(&sandbox, &repo).as_str()), ("clean", "clean"));
}

#[test]
fn a_payload_behind_an_absolute_link_is_taken_out_of_main_on_every_run() {
    let (sandbox, repo) = sandboxed("fix-linked-absolute");
    written(&repo, "tools/e/tasks.json", &payload_tasks());
    linked(&repo, repo.join("tools/e").to_str().unwrap(), ".vscode");
    committed(&sandbox, &repo);
    for _ in 0..2 {
        let said = fixed(&sandbox, &repo);
        assert!(said.contains("prepared 1 change(s)") && !said.contains("behind-a-link"), "{said}");
        assert_eq!(changed_on_the_branch(&sandbox, &repo), "D\ttools/e/tasks.json");
        assert!(!repo.join("tools/e/tasks.json").exists() && repo.join(".vscode").is_symlink());
    }
}

#[test]
fn a_branch_that_keeps_a_payload_only_your_branch_links_to_is_said_to_remove_only_some() {
    let (sandbox, repo) = sandboxed("fix-linked-feature-beside");
    written(&repo, "tools/e/tasks.json", &payload_tasks());
    written(&repo, "app/.vscode/tasks.json", &payload_tasks());
    committed(&sandbox, &repo);
    git(&sandbox, &repo, &["checkout", "-q", "-b", "feature"]);
    linked(&repo, "tools/e", ".vscode");
    committed(&sandbox, &repo);
    let said = fixed(&sandbox, &repo);
    assert_left_on_main(&said, "tools/e/tasks.json");
    assert!(said.contains("PARTIAL — prepared 1 change(s)") && said.contains("removes only some of the files with it from 'main'"), "{said}");
    assert_eq!(changed_on_the_branch(&sandbox, &repo), "D\tapp/.vscode/tasks.json");
}

#[test]
fn a_link_new_on_a_feature_branch_leaves_the_file_main_stores_to_the_operator() {
    for (at, (file, target, link)) in [("tools/e/tasks.json", "tools/e", ".vscode"), ("tools/t.json", "../tools/t.json", ".vscode/tasks.json")].into_iter().enumerate() {
        let (sandbox, repo) = sandboxed(&format!("fix-linked-feature-{at}"));
        written(&repo, file, &payload_tasks());
        let on_main = committed(&sandbox, &repo);
        git(&sandbox, &repo, &["checkout", "-q", "-b", "feature"]);
        linked(&repo, target, link);
        committed(&sandbox, &repo);
        assert_left_on_main(&fixed(&sandbox, &repo), file);
        assert_eq!(git(&sandbox, &repo, &["rev-parse", "main"]), on_main);
    }
}

#[test]
fn a_clean_file_main_stores_where_the_checkout_had_the_payload_is_not_named() {
    let (sandbox, repo) = sandboxed("fix-linked-feature-clean");
    written(&repo, "tools/e/tasks.json", CLEAN_TASKS);
    committed(&sandbox, &repo);
    git(&sandbox, &repo, &["checkout", "-q", "-b", "feature"]);
    written(&repo, "tools/e/tasks.json", &payload_tasks());
    linked(&repo, "tools/e", ".vscode");
    committed(&sandbox, &repo);
    let said = fixed(&sandbox, &repo);
    assert!(said.contains("'main' has no confirmed finding left") && !said.contains("still stores this file"), "{said}");
}
