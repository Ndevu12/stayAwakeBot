//! Tests that a scan and the hook after a pull judge a file by the name an editor or an agent opens it by through a link.

#![cfg(unix)]

mod support;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use support::hooked_repository::Hooked;
use support::linked_tool_folder::{CLEAN_TASKS, committed, linked, payload_agent_settings, payload_tasks, scanned, written};
use support::payload_repository::{git, ran, repository, saw};

#[test]
fn a_linked_tool_folder_is_judged_by_the_name_of_the_link() {
    let (tasks, settings) = (payload_tasks(), payload_agent_settings());
    for (at, (link, file, text)) in [(".vscode", "tasks.json", &tasks), ("app/.vscode", "tasks.json", &tasks), (".claude", "settings.json", &settings)].into_iter().enumerate() {
        let sandbox = Isolated::new(&format!("linked-tool-folder-{at}")).unwrap();
        let repo = repository(&sandbox);
        written(&repo, &format!("tools/kept/{file}"), text);
        linked(&repo, if link.contains('/') { "../tools/kept" } else { "tools/kept" }, link);
        committed(&sandbox, &repo);
        assert_eq!(scanned(&sandbox, &repo), ("infected".to_string(), vec![format!("{link}/{file}")]), "{link}");
    }
}

#[test]
fn a_linked_tool_folder_that_holds_a_link_is_judged_too() {
    let sandbox = Isolated::new("linked-tool-folder-chain").unwrap();
    let repo = repository(&sandbox);
    written(&repo, "tools/t.json", &payload_tasks());
    linked(&repo, "../t.json", "tools/kept/tasks.json");
    linked(&repo, "tools/kept", "editor");
    linked(&repo, "editor", ".vscode");
    committed(&sandbox, &repo);
    assert_eq!(scanned(&sandbox, &repo), ("infected".to_string(), vec![".vscode/tasks.json".to_string()]));
}

#[test]
fn a_tracked_link_in_a_tracked_folder_of_packages_is_judged_like_a_folder_there() {
    let sandbox = Isolated::new("linked-tool-folder-packages").unwrap();
    let repo = repository(&sandbox);
    written(&repo, "tools/kept/tasks.json", &payload_tasks());
    linked(&repo, "../../tools/kept", "node_modules/x/.vscode");
    committed(&sandbox, &repo);
    assert_eq!(scanned(&sandbox, &repo), ("infected".to_string(), vec!["node_modules/x/.vscode/tasks.json".to_string()]));
}

#[test]
fn a_linked_tool_folder_that_cannot_be_opened_is_not_called_clean() {
    let sandbox = Isolated::new("linked-tool-folder-locked").unwrap();
    let repo = repository(&sandbox);
    written(&repo, ".gitignore", "dist\n");
    linked(&repo, "dist/kept", ".vscode");
    committed(&sandbox, &repo);
    written(&repo, "dist/kept/tasks.json", &payload_tasks());
    fs::set_permissions(repo.join("dist"), fs::Permissions::from_mode(0o000)).unwrap();
    let said = saw(&sandbox, &repo, &["scan", "."], None);
    fs::set_permissions(repo.join("dist"), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(said.said().contains(".vscode") && said.code != Some(0), "{}", said.said());
}

/// Scan some paths in the shell's way from a folder, giving each verdict and the paths found.
fn scanned_from(sandbox: &Isolated, repo: &Path, folder: &str, named: &str) -> (Vec<String>, BTreeSet<String>) {
    let typed = format!("cd {folder} && '{}' scan --json {named}", env!("CARGO_BIN_EXE_saw"));
    let said = ran(sandbox, Path::new("/bin/sh"), &["-c", &typed], repo, None);
    let report: serde_json::Value = serde_json::from_slice(&said.stdout).unwrap_or_else(|_| panic!("{named}: {}", said.said()));
    let results = report["results"].as_array().unwrap();
    let found = results.iter().flat_map(|result| result["findings"].as_array().unwrap()).map(|finding| finding["path"].as_str().unwrap().to_string());
    (results.iter().map(|result| result["verdict"].as_str().unwrap().to_string()).collect(), found.collect())
}

#[test]
fn a_path_named_through_a_link_is_judged_by_the_name_it_was_given() {
    let sandbox = Isolated::new("linked-tool-folder-named").unwrap();
    let repo = repository(&sandbox);
    written(&repo, "tools/kept/tasks.json", &payload_tasks());
    written(&repo, "tools/clean/tasks.json", CLEAN_TASKS);
    linked(&repo, "tools/kept", ".vscode");
    linked(&repo, "../tools/clean", "app/.vscode");
    committed(&sandbox, &repo);
    let found = BTreeSet::from([".vscode/tasks.json".to_string()]);
    for (folder, named) in [(".", ".vscode"), (".", ".vscode/"), (".", ".vscode/tasks.json"), (".vscode", "."), (".vscode", "tasks.json"), ("tools", "../.vscode")] {
        let (verdicts, paths) = scanned_from(&sandbox, &repo, folder, named);
        assert!(verdicts.contains(&"infected".to_string()) && paths == found, "{folder} {named}: {verdicts:?} {paths:?}");
    }
    for (folder, named) in [(".", "app/.vscode"), (".", "app/.vscode/tasks.json"), ("app/.vscode", "."), (".", "tools/kept"), (".", "tools/kept/tasks.json")] {
        let (verdicts, paths) = scanned_from(&sandbox, &repo, folder, named);
        assert!(verdicts.iter().all(|verdict| verdict == "clean") && paths.is_empty(), "{folder} {named}: {verdicts:?} {paths:?}");
    }
}

#[test]
fn a_scan_ends_and_stays_clean_where_a_tool_folder_leads_back_out_or_nowhere() {
    let sandbox = Isolated::new("linked-tool-folder-ends").unwrap();
    let repo = repository(&sandbox);
    linked(&repo, ".", ".vscode");
    linked(&repo, "gone", ".claude");
    written(&repo, "tools/kept/tasks.json", CLEAN_TASKS);
    linked(&repo, "../tools/kept", "app/.vscode");
    committed(&sandbox, &repo);
    assert_eq!(scanned(&sandbox, &repo).0, "clean");
}

#[test]
fn a_tool_folder_outside_the_repository_stays_out_of_the_report() {
    let sandbox = Isolated::new("linked-tool-folder-outside").unwrap();
    let repo = repository(&sandbox);
    written(repo.parent().unwrap(), "mine/tasks.json", &payload_tasks());
    linked(&repo, "../mine", ".vscode");
    committed(&sandbox, &repo);
    let (_, paths) = scanned(&sandbox, &repo);
    assert!(!paths.iter().any(|path| path.ends_with("tasks.json")), "{paths:?}");
}

#[test]
fn the_hook_after_a_pull_judges_a_link_whose_file_changed() {
    for (at, (target, link)) in [("../tools/kept/tasks.json", ".vscode/tasks.json"), ("tools/kept", ".vscode")].into_iter().enumerate() {
        let sandbox = Isolated::new(&format!("linked-file-changed-{at}")).unwrap();
        let hooked = Hooked::with_config(sandbox, "allowlist: []\n");
        let (sandbox, repo) = (&hooked.sandbox, &hooked.repo);
        written(repo, "tools/kept/tasks.json", CLEAN_TASKS);
        linked(repo, target, link);
        let clean = committed(sandbox, repo);
        assert_eq!(hooked.clone_hook().code, Some(0), "{link}");
        written(repo, "tools/kept/tasks.json", &payload_tasks());
        committed(sandbox, repo);
        git(sandbox, repo, &["update-ref", "ORIG_HEAD", &clean]);
        let said = hooked.hook("post-merge", &["0"], None);
        assert!(said.said().contains("WORM DETECTED") && said.said().contains(".vscode/tasks.json"), "{link}: {}", said.said());
    }
}
