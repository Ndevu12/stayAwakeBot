//! `saw fix amend` where the settings and the tasks file a worm brought together come again at other times.

#[path = "support/amend_repository.rs"]
mod amend_repository;

use amend_repository::{Repository, autorun_line, loader_line, task_file};

const SETTINGS: &str = ".vscode/settings.json";
const TASKS: &str = ".vscode/tasks.json";

fn infected_settings() -> String {
    format!("{{\n  \"editor.tabSize\": 2,\n{}  \"files.eol\": \"\\n\"\n}}\n", autorun_line())
}

/// Commit the settings and the tasks file together, then both removed, and give the first commit.
fn worm_cleaned_up(repository: &Repository) -> String {
    repository.commit("start", &[("a.js", "1\n")]);
    repository.commit("worm", &[(SETTINGS, &infected_settings()), (TASKS, &task_file())]);
    let worm = repository.git(&["rev-parse", "HEAD"]);
    repository.git(&["rm", "-q", "-r", ".vscode"]);
    repository.commit("clean up", &[]);
    worm
}

#[test]
fn settings_that_come_again_after_a_payload_merge_lose_their_line_everywhere() {
    let repository = Repository::new("came-again");
    let worm = worm_cleaned_up(&repository);
    repository.merge_with(&[("lib/evil.js", &loader_line())]);
    repository.commit("the settings alone", &[(SETTINGS, &infected_settings())]);
    let alone = repository.git(&["rev-parse", "HEAD"]);
    repository.delete(SETTINGS);
    let ready = repository.rewritten();
    for commit in [worm, alone] {
        assert!(!repository.text_at(&ready.mapping[&commit], SETTINGS).contains("allowAutomaticTasks"), "{:?}", ready.leading_reasons);
    }
}

#[test]
fn settings_and_tasks_that_come_again_apart_lose_their_line_where_they_were_together() {
    let repository = Repository::new("came-apart");
    let worm = worm_cleaned_up(&repository);
    repository.commit("the settings alone", &[(SETTINGS, &infected_settings())]);
    repository.delete(SETTINGS);
    repository.commit("the tasks alone", &[(TASKS, &task_file())]);
    repository.delete(TASKS);
    repository.commit("my settings", &[(SETTINGS, "{\"editor.tabSize\": 4}\n")]);
    let ready = repository.rewritten();
    assert!(!repository.text_at(&ready.mapping[&worm], SETTINGS).contains("allowAutomaticTasks"), "{:?}", ready.leading_reasons);
}
