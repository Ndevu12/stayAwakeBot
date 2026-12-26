//! Tests that a fix repairs the file a link at a tool's file name leads to, and names one it leaves on the disk.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::linked_tool_folder::{committed, linked, payload_tasks, scanned, written};
use support::payload_repository::{git, repository, saw};

const NAME: &str = ".vscode/tasks.json";
const FILE: &str = "tools/t.json";
const NOT_CLEAN: &str = "your checkout is not clean; 1 infected file(s) a removed link led to are still on your disk";

/// Make a repository in a sandbox whose operator has a name for commits.
fn sandboxed(name: &str) -> (Isolated, PathBuf) {
    let sandbox = Isolated::new(name).unwrap();
    let repo = repository(&sandbox);
    git(&sandbox, &repo, &["config", "user.name", "Operator"]);
    git(&sandbox, &repo, &["config", "user.email", "operator@example.invalid"]);
    (sandbox, repo)
}

/// Accept the payload at its own path in the operator's config, giving the config.
fn accepted(repo: &Path) -> String {
    let config = repo.with_file_name("saw.yml");
    fs::write(&config, ["allowlist:\n  - signature: vscode-task-", "runs-font\n    path_glob: 'tools/t.json'\n"].concat()).unwrap();
    config.to_str().unwrap().to_string()
}

#[test]
fn the_payload_a_linked_tasks_file_leads_to_is_removed_and_the_link_stays() {
    let (sandbox, repo) = sandboxed("fix-linked-file");
    written(&repo, FILE, &payload_tasks());
    linked(&repo, "../tools/t.json", NAME);
    committed(&sandbox, &repo);
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(said.contains("prepared 1 change(s)") && said.contains("changed behind a link: tools/t.json (opened as .vscode/tasks.json)"), "{said}");
    assert!(!repo.join(FILE).exists() && repo.join(NAME).is_symlink() && !said.contains("is in your checkout too"), "{said}");
    assert_eq!(git(&sandbox, &repo, &["diff", "--name-status", "main", "security/auto-clean-main"]), format!("D\t{FILE}"));
    assert_eq!(scanned(&sandbox, &repo).0, "clean");
}

#[test]
fn an_infected_file_a_removed_link_led_to_is_named_and_the_checkout_is_not_called_clean() {
    for outside in [true, false] {
        let (sandbox, repo) = sandboxed(&format!("fix-linked-file-left-{outside}"));
        let file = if outside { repo.with_file_name("mine").join("t.json") } else { repo.join(FILE) };
        written(file.parent().unwrap(), "t.json", &payload_tasks());
        written(&repo, ".gitignore", "tools/\n");
        linked(&repo, if outside { "../../mine/t.json" } else { "../tools/t.json" }, NAME);
        committed(&sandbox, &repo);
        let said = saw(&sandbox, &repo, &["fix", "."], None).said();
        assert!(said.contains(NOT_CLEAN) && !said.contains("your checkout is cleaned"), "{said}");
        assert!(said.contains(&format!("read this file, and delete it when nothing needs it: {} (was opened as {NAME})", file.display())), "{said}");
        assert!(file.exists() && !repo.join(NAME).is_symlink());
    }
}

#[test]
fn the_file_of_a_link_you_deleted_or_replaced_without_a_commit_is_named() {
    for (at, (link, file, target)) in [(NAME, FILE, "../tools/t.json"), (".vscode", "tools/e/tasks.json", "tools/e")].into_iter().enumerate() {
        for change in ["deleted", "replaced", "on-your-branch"] {
            let (sandbox, repo) = sandboxed(&format!("fix-linked-file-{change}-{at}"));
            written(&repo, "a.js", "1\n");
            committed(&sandbox, &repo);
            if change == "on-your-branch" {
                git(&sandbox, &repo, &["switch", "-qc", "feature"]);
            }
            written(&repo, file, &payload_tasks());
            linked(&repo, target, link);
            committed(&sandbox, &repo);
            fs::remove_file(repo.join(link)).unwrap();
            if change == "replaced" {
                written(&repo, NAME, "{}\n");
            }
            let before = git(&sandbox, &repo, &["status", "--porcelain"]);
            let said = saw(&sandbox, &repo, &["fix", "."], None).said();
            assert!(said.contains(NOT_CLEAN) && said.contains("your history still carries it"), "{change} {link}: {said}");
            assert!(said.contains(&format!("{} (was opened as {NAME})", repo.join(file).display())), "{change} {link}: {said}");
            assert_eq!((repo.join(file).exists(), git(&sandbox, &repo, &["status", "--porcelain"])), (true, before), "{change} {link}: {said}");
        }
    }
}

#[test]
fn a_link_you_deleted_names_no_file_that_is_gone_clean_or_accepted() {
    for change in ["gone", "clean", "accepted"] {
        let (sandbox, repo) = sandboxed(&format!("fix-linked-file-none-{change}"));
        written(&repo, FILE, &payload_tasks());
        linked(&repo, "../tools/t.json", NAME);
        committed(&sandbox, &repo);
        fs::remove_file(repo.join(NAME)).unwrap();
        match change {
            "gone" => fs::remove_file(repo.join(FILE)).unwrap(),
            "clean" => written(&repo, FILE, "{}\n"),
            _ => {}
        }
        let config = accepted(&repo);
        let args = if change == "accepted" { &["fix", "--config", &config, "."][..] } else { &["fix", "."] };
        let said = saw(&sandbox, &repo, args, None).said();
        assert!(!said.contains("not clean") && !said.contains("read this file"), "{change}: {said}");
        assert_eq!(said.contains("your history still carries it"), change != "accepted", "{change}: {said}");
    }
}

#[test]
fn a_link_to_a_file_the_allowlist_accepts_stays() {
    let (sandbox, repo) = sandboxed("fix-linked-file-accepted");
    written(&repo, FILE, &payload_tasks());
    linked(&repo, "../tools/t.json", NAME);
    committed(&sandbox, &repo);
    let said = saw(&sandbox, &repo, &["fix", "--config", &accepted(&repo), "."], None).said();
    assert!(repo.join(NAME).is_symlink() && repo.join(FILE).exists(), "{said}");
    assert!(said.contains("left, because your allowlist accepts it: tools/t.json (opened as .vscode/tasks.json)"), "{said}");
    assert_eq!(git(&sandbox, &repo, &["status", "--porcelain"]), "", "{said}");
}

#[test]
fn a_link_that_led_to_a_clean_file_names_none() {
    let (sandbox, repo) = sandboxed("fix-linked-file-clean");
    written(&repo, ".vscode/tasks.json", &payload_tasks());
    written(&repo, "tools/clean.json", "{}\n");
    linked(&repo, "../tools/clean.json", ".vscode/launch.json");
    committed(&sandbox, &repo);
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(!said.contains("read this file") && repo.join(".vscode/launch.json").is_symlink(), "{said}");
}

#[test]
fn a_file_left_behind_a_link_is_named_in_text_and_in_json() {
    for (at, args) in [&["fix", "."][..], &["fix", "--json", "."]].into_iter().enumerate() {
        let (sandbox, repo) = sandboxed(&format!("fix-linked-file-named-{at}"));
        written(&repo, ".gitignore", "tools/\n");
        written(&repo, FILE, &payload_tasks());
        linked(&repo, "../tools/t.json", NAME);
        committed(&sandbox, &repo);
        let said = saw(&sandbox, &repo, args, None).said();
        assert!(said.contains(repo.join(FILE).to_str().unwrap()), "{args:?}: {said}");
    }
}

#[test]
fn editor_settings_behind_a_link_under_another_name_are_repaired_beside_a_confirmed_task() {
    let (sandbox, repo) = sandboxed("fix-linked-settings");
    let line = ["\"task.allow", "AutomaticTasks\": \"on\""].concat();
    written(&repo, "config/vs.json", &format!("{{\n  \"editor.tabSize\": 2,\n  {line}\n}}\n"));
    linked(&repo, "../config/vs.json", ".vscode/settings.json");
    written(&repo, NAME, &payload_tasks());
    committed(&sandbox, &repo);
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(said.contains("changed behind a link: config/vs.json (opened as .vscode/settings.json)") && repo.join(".vscode/settings.json").is_symlink(), "{said}");
    for left in [fs::read_to_string(repo.join("config/vs.json")).unwrap(), git(&sandbox, &repo, &["show", "security/auto-clean-main:config/vs.json"])] {
        assert!(left.contains("editor.tabSize") && !left.contains(&line), "{left}");
    }
    assert_eq!(git(&sandbox, &repo, &["diff", "--name-status", "main", "security/auto-clean-main"]), format!("D\t{NAME}\nM\tconfig/vs.json"));
}
