//! `saw fix amend` where the operator's own link is at the path of a file an infected merge brought.
#![cfg(unix)]

#[path = "support/amend_repository.rs"]
mod amend_repository;

use std::os::unix::fs::symlink;

use amend_repository::{Repository, autorun_line, loader_line, named, task_file};

const SETTINGS: &str = ".vscode/settings.json";
const OWN_SETTINGS: &str = r#"{"editor.tabSize":2,"files.eol":"\n"}"#;
const TASKS: &str = ".vscode/tasks.json";

fn infected_settings() -> String {
    format!("{{\n  \"editor.tabSize\": 2,\n{}  \"files.eol\": \"\\n\"\n}}\n", autorun_line())
}

/// The settings a commit holds, their spacing left out.
fn settings_left(repository: &Repository, commit: &str) -> String {
    repository.text_at(commit, SETTINGS).split_whitespace().collect()
}

/// Commit a link in place of whatever lies at a path.
fn link(repository: &Repository, path: &str, target: &str) {
    let place = repository.path.join(path);
    let _ = std::fs::remove_file(&place);
    std::fs::create_dir_all(place.parent().unwrap()).unwrap();
    symlink(target, &place).unwrap();
    repository.commit("my link", &[]);
}

/// What a commit holds at a path: the mode and the object, empty for nothing.
fn held(repository: &Repository, commit: &str, path: &str) -> String {
    repository.git(&["ls-tree", commit, "--", path])
}

#[test]
fn settings_a_merge_brought_leave_it_when_a_link_took_their_path_later() {
    let repository = Repository::new("amend-link-later");
    repository.commit("start", &[("conf.json", "{}\n")]);
    let merge = repository.merge_with(&[(SETTINGS, &infected_settings()), (TASKS, &task_file())]);
    repository.git(&["rm", "-q", "-r", ".vscode"]);
    link(&repository, SETTINGS, "../conf.json");
    let mine = held(&repository, "main", SETTINGS);
    let ready = repository.rewritten();
    assert_eq!(repository.files_at(&ready.mapping[&merge]), named(&["conf.json", "main.txt", "side.txt"]), "{:?}", ready.leading_reasons);
    assert_eq!(held(&repository, "main", SETTINGS), mine);
}

#[test]
fn settings_that_came_before_their_task_lose_the_line_when_a_link_took_their_path_later() {
    let repository = Repository::new("amend-link-apart");
    repository.commit("start", &[("conf.json", "{}\n")]);
    repository.commit("settings", &[(SETTINGS, &infected_settings())]);
    let settings = repository.git(&["rev-parse", "HEAD"]);
    repository.commit("task", &[(TASKS, &task_file())]);
    let task = repository.git(&["rev-parse", "HEAD"]);
    repository.git(&["rm", "-q", "-r", ".vscode"]);
    link(&repository, SETTINGS, "../conf.json");
    let ready = repository.rewritten();
    for commit in [settings, task] {
        assert_eq!(settings_left(&repository, &ready.mapping[&commit]), OWN_SETTINGS, "{:?}", ready.leading_reasons);
        assert_eq!(repository.files_at(&ready.mapping[&commit]), named(&[SETTINGS, "conf.json"]));
    }
}

#[test]
fn settings_put_back_over_a_link_keep_their_own_lines() {
    let repository = Repository::new("amend-link-put-back");
    repository.commit("start", &[("conf.json", "{}\n")]);
    let merge = repository.merge_with(&[(SETTINGS, &infected_settings()), (TASKS, &task_file())]);
    link(&repository, SETTINGS, "../conf.json");
    let linked = held(&repository, "main", SETTINGS);
    let link_commit = repository.git(&["rev-parse", "HEAD"]);
    repository.git(&["rm", "-q", "-f", SETTINGS]);
    repository.commit("my settings again", &[(SETTINGS, &infected_settings())]);
    let ready = repository.rewritten();
    for commit in [ready.mapping[&merge].as_str(), "main"] {
        assert_eq!(settings_left(&repository, commit), OWN_SETTINGS, "{:?}", ready.leading_reasons);
    }
    assert_eq!(held(&repository, &ready.mapping[&link_commit], SETTINGS), linked);
}

#[test]
fn settings_lose_the_line_beside_a_tasks_file_named_in_other_letter_case() {
    let repository = Repository::new("amend-link-letter-case");
    repository.commit("start", &[("conf.json", "{}\n")]);
    repository.commit("settings", &[(SETTINGS, &infected_settings())]);
    repository.commit("task", &[(".vscode/Tasks.json", &task_file())]);
    let task = repository.git(&["rev-parse", "HEAD"]);
    repository.git(&["rm", "-q", "-r", ".vscode"]);
    link(&repository, SETTINGS, "../conf.json");
    let ready = repository.rewritten();
    assert_eq!(settings_left(&repository, &ready.mapping[&task]), OWN_SETTINGS, "{:?}", ready.leading_reasons);
}

#[test]
fn a_payload_a_merge_brought_leaves_it_when_a_link_took_its_path_later() {
    let repository = Repository::new("amend-link-payload");
    repository.commit("start", &[("conf.js", "module.exports = 1;\n")]);
    let merge = repository.merge_with(&[("lib/tool.js", &loader_line())]);
    repository.delete("lib/tool.js");
    link(&repository, "lib/tool.js", "../conf.js");
    let mine = held(&repository, "main", "lib/tool.js");
    let ready = repository.rewritten();
    assert_eq!(repository.files_at(&ready.mapping[&merge]), named(&["conf.js", "main.txt", "side.txt"]), "{:?}", ready.leading_reasons);
    assert_eq!(held(&repository, "main", "lib/tool.js"), mine);
}

#[test]
fn settings_a_merge_put_over_a_link_keep_only_their_own_lines() {
    let repository = Repository::new("amend-link-before");
    repository.commit("start", &[("conf.json", "{}\n")]);
    link(&repository, SETTINGS, "../conf.json");
    let mine = held(&repository, "main", SETTINGS);
    repository.git(&["checkout", "-q", "-b", "side"]);
    repository.commit("side", &[("side.txt", "side\n")]);
    repository.git(&["checkout", "-q", "main"]);
    repository.commit("main goes on", &[("main.txt", "main\n")]);
    repository.git(&["merge", "-q", "--no-ff", "--no-commit", "side"]);
    repository.git(&["rm", "-q", "-f", SETTINGS]);
    repository.commit("merge side", &[(SETTINGS, &infected_settings()), (TASKS, &task_file())]);
    let merge = repository.git(&["rev-parse", "HEAD"]);
    repository.git(&["branch", "-q", "-D", "side"]);
    repository.git(&["rm", "-q", "-r", ".vscode"]);
    link(&repository, SETTINGS, "../conf.json");
    let ready = repository.rewritten();
    assert_eq!(repository.files_at(&ready.mapping[&merge]), named(&[SETTINGS, "conf.json", "main.txt", "side.txt"]), "{:?}", ready.leading_reasons);
    assert_eq!(settings_left(&repository, &ready.mapping[&merge]), OWN_SETTINGS);
    assert_eq!(held(&repository, "main", SETTINGS), mine);
}
