//! Tests that a link that goes in and out of a folder nobody made yet is judged by the file it opens once the folder is there.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::PathBuf;

use saw_platform::sandbox::Isolated;
use serde_json::Value;
use support::branches::result_of;
use support::linked_tool_folder::{committed, linked, payload_agent_settings, payload_tasks, written};
use support::payload_repository::{NO_COMMIT, git, repository, saw};

const TASKS: &str = ".vscode/tasks.json";

/// Make a repository that ignores the folder its packages are installed in, which is not there.
fn without_packages(name: &str) -> (Isolated, PathBuf) {
    let sandbox = Isolated::new(name).unwrap();
    let repo = repository(&sandbox);
    git(&sandbox, &repo, &["config", "user.name", "Operator"]);
    git(&sandbox, &repo, &["config", "user.email", "operator@example.invalid"]);
    written(&repo, ".gitignore", "node_modules/\n");
    (sandbox, repo)
}

fn confirmed(result: &Value) -> Vec<&str> {
    let findings = result["findings"].as_array().unwrap().iter().filter(|finding| finding["confidence"] == "confirmed");
    findings.map(|finding| finding["path"].as_str().unwrap()).collect()
}

#[test]
fn a_payload_behind_such_a_link_is_found_before_the_folder_is_made() {
    for (name, target, link, opened) in [
        ("file", "../node_modules/../tools/tasks.json", TASKS, TASKS),
        ("deeper", "../node_modules/left-pad/../../tools/tasks.json", TASKS, TASKS),
        ("folder", "node_modules/../tools", ".vscode", TASKS),
        ("agent", "../node_modules/../tools/agent.json", ".claude/settings.json", ".claude/settings.json"),
    ] {
        let (sandbox, repo) = without_packages(&format!("missing-{name}"));
        written(&repo, "tools/tasks.json", &payload_tasks());
        written(&repo, "tools/agent.json", &payload_agent_settings());
        linked(&repo, target, link);
        let commit = committed(&sandbox, &repo);
        for options in [&[][..], &["--branches"], &["--history"]] {
            let result = result_of(&sandbox, &repo, options);
            assert_eq!((result["verdict"].as_str(), confirmed(&result)), (Some("infected"), vec![opened]), "{name} {options:?}: {result}");
        }
        let pushed = format!("refs/heads/main {commit} refs/heads/main {NO_COMMIT}\n");
        let push = saw(&sandbox, &repo, &["hook", "run", "pre-push", "origin", "https://example.invalid/repo.git"], Some(pushed.as_bytes()));
        assert!(!push.success() && push.said().contains(opened), "{name}: {}", push.said());
        fs::create_dir_all(repo.join("node_modules/left-pad")).unwrap();
        assert_eq!(confirmed(&result_of(&sandbox, &repo, &[])), [opened], "{name} with the folder");
    }
}

#[test]
fn a_fix_takes_the_payload_out_before_the_folder_is_made() {
    let (sandbox, repo) = without_packages("missing-fix");
    written(&repo, "tools/t.json", &payload_tasks());
    linked(&repo, "../node_modules/../tools/t.json", TASKS);
    committed(&sandbox, &repo);
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(said.contains("prepared 1 change(s)") && said.contains("changed behind a link: tools/t.json (opened as .vscode/tasks.json)"), "{said}");
    assert!(!repo.join("tools/t.json").exists() && !said.contains("is in your checkout too"), "{said}");
    assert_eq!(git(&sandbox, &repo, &["diff", "--name-status", "main", "security/auto-clean-main"]), "D\ttools/t.json");
}

#[test]
fn a_link_that_ends_in_the_folder_or_goes_through_a_file_opens_nothing() {
    let (sandbox, repo) = without_packages("missing-nothing");
    written(&repo, "tools/t.json", &payload_tasks());
    linked(&repo, "../node_modules/x/tasks.json", TASKS);
    linked(&repo, "../node_modules/.bin/x", "bin/x");
    linked(&repo, "../.gitignore/../tools/t.json", "app/.vscode/tasks.json");
    linked(&repo, "loop", "loop");
    for (folder, target) in [("a", "../../node_modules/../.gitignore/../tools/t.json"), ("b", "../../node_modules/../loop/../tools/t.json"), ("c", "../../node_modules/../tools/t.json/"), ("d", "../../tools/t.json/"), ("e", "../../node_modules/../tools/t.json/."), ("f", "../../tools/t.json/.")] {
        linked(&repo, target, &format!("{folder}/.vscode/tasks.json"));
    }
    let commit = committed(&sandbox, &repo);
    for options in [&[][..], &["--branches"], &["--history"]] {
        let result = result_of(&sandbox, &repo, options);
        assert_eq!(result["verdict"], "clean", "{commit} {options:?}: {result}");
    }
}

#[test]
fn the_content_of_a_sensitive_file_behind_such_a_link_stays_out_of_the_report() {
    let (sandbox, repo) = without_packages("missing-sensitive");
    written(&sandbox.root().join("home"), ".ssh/id_rsa", "a secret of the operator\n");
    let up = "../".repeat(repo.strip_prefix(sandbox.root()).unwrap().components().count());
    linked(&repo, &format!("../node_modules/../{up}home/.ssh/id_rsa"), "docs/a.js");
    committed(&sandbox, &repo);
    linked(&repo, "node_modules/../tools", ".vscode");
    linked(&repo, &format!("../{up}home/.ssh/id_rsa"), "tools/tasks.json");
    written(&sandbox.root().join("home"), ".ssh/id_rsa", &payload_tasks());
    let result = result_of(&sandbox, &repo, &[]);
    let sensitive = |name: &str| result.to_string().contains(&format!("`{name}` points at a sensitive file outside this folder"));
    assert!(sensitive("docs/a.js") && sensitive("tools/tasks.json"), "{result}");
    assert!(!result["findings"].as_array().unwrap().iter().any(|finding| finding["signature_id"].as_str().unwrap().starts_with("vscode")), "{result}");
}

#[test]
fn a_push_and_the_past_commits_name_a_payload_over_a_name_the_commit_has_in_other_letters() {
    for (name, over) in [("file", "readme.md"), ("linked", "Dist"), ("harmless", "Dist"), ("broken", "Gone")] {
        let (sandbox, repo) = without_packages(&format!("missing-letters-{name}"));
        written(&repo, "README.md", "text\n");
        written(&repo, "other/place/keep", "text\n");
        if name == "harmless" {
            written(&repo, "other/tools/t.json", "{}\n");
        }
        linked(&repo, "other/place", "dist");
        linked(&repo, "nowhere", "gone");
        written(&repo, "tools/t.json", &payload_tasks());
        linked(&repo, &format!("../{over}/../tools/t.json"), TASKS);
        let commit = committed(&sandbox, &repo);
        let history = saw(&sandbox, &repo, &["scan", ".", "--history"], None);
        let history = String::from_utf8_lossy(&history.stdout);
        assert!(history.contains(&format!("still stored with the payload in this repository's history: {TASKS}")), "{name}: {history}");
        let pushed = format!("refs/heads/main {commit} refs/heads/main {NO_COMMIT}\n");
        let push = saw(&sandbox, &repo, &["hook", "run", "pre-push", "origin", "https://example.invalid/repo.git"], Some(pushed.as_bytes()));
        assert!(!push.success() && push.said().contains(TASKS), "{name}: {}", push.said());
    }
}

#[test]
fn a_fix_names_the_file_a_deleted_link_led_to_over_such_a_folder() {
    for (over, staged) in [("node_modules", false), ("readme.md", false), ("node_modules", true), ("readme.md", true)] {
        let (sandbox, repo) = without_packages(&format!("missing-deleted-{over}-{staged}"));
        written(&repo, "README.md", "text\n");
        if staged {
            committed(&sandbox, &repo);
        }
        written(&repo, "tools/t.json", &payload_tasks());
        linked(&repo, &format!("../{over}/../tools/t.json"), TASKS);
        if staged {
            git(&sandbox, &repo, &["add", "-A"]);
        } else {
            committed(&sandbox, &repo);
        }
        fs::remove_file(repo.join(TASKS)).unwrap();
        let said = saw(&sandbox, &repo, &["fix", "."], None).said();
        assert!(said.contains("your checkout is not clean; 1 infected file(s) a removed link led to are still on your disk"), "{over} {staged}: {said}");
    }
}

#[test]
fn a_fix_that_leaves_the_payload_says_so_before_the_folder_is_made() {
    for (name, target) in [("inside", "../t.json"), ("outside", "../../../other/t.json")] {
        for (stored, staged_only) in [("committed", false), ("staged", true)] {
            let (sandbox, repo) = without_packages(&format!("missing-left-{name}-{stored}"));
            written(&repo, "keep", "text\n");
            committed(&sandbox, &repo);
            written(repo.parent().unwrap(), "other/t.json", &payload_tasks());
            written(&repo, "tools/t.json", &payload_tasks());
            linked(&repo, target, "tools/e/tasks.json");
            linked(&repo, "gen/../tools/e", ".vscode");
            if staged_only {
                git(&sandbox, &repo, &["add", "-A"]);
            } else {
                committed(&sandbox, &repo);
            }
            let said = saw(&sandbox, &repo, &["fix", "."], None).said();
            assert!(said.contains("your checkout is not clean") && said.contains(TASKS), "{name} {stored}: {said}");
        }
    }
}

#[test]
fn a_fix_names_a_submodule_that_stores_such_a_folder_link() {
    let (sandbox, repo) = without_packages("missing-submodule");
    let library = repo.with_file_name("library");
    git(&sandbox, &repo, &["init", "-q", "-b", "main", library.to_str().unwrap()]);
    written(&library, "tools/tasks.json", &payload_tasks());
    linked(&library, "gen/../tools", ".vscode");
    committed(&sandbox, &library);
    git(&sandbox, &repo, &["-c", "protocol.file.allow=always", "submodule", "add", "-q", library.to_str().unwrap(), "vendor/s"]);
    committed(&sandbox, &repo);
    let said = saw(&sandbox, &repo, &["fix", "."], None).said();
    assert!(said.contains("1 confirmed finding(s) need manual review") && said.contains("vendor/s") && !said.contains("no confirmed finding left"), "{said}");
}
