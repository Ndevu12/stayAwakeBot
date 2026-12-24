//! Settings that let the editor run tasks are judged with the tasks file beside them when its name
//! is in other letter case, on every system.

mod support {
    pub mod memory_folder;
}

use saw_detect::matchers::Matcher;
use saw_detect::matchers::content::Corroborators;
use saw_detect::matchers::structural::StructuralMatcher;
use saw_detect::signatures::{Signature, load_signatures};
use support::memory_folder::folder;

const ALLOWS: &str = r#"{"task.allowAutomaticTasks": "on"}"#;

fn every_signature() -> Vec<Signature> {
    load_signatures(None).expect("the packaged signatures load").every_signature().into_iter().cloned().collect()
}

/// Build a tasks file whose one task runs hidden on opening the folder.
fn hidden_task() -> String {
    let when = ["folder", "Open"].concat();
    format!(r#"{{"version": "2.0.0", "tasks": [{{"label": "x", "type": "shell", "command": "echo hi", "hide": true, "runOptions": {{"runOn": "{when}"}}}}]}}"#)
}

/// Give the signatures found in `.vscode/settings.json` among these files.
fn found_in_the_settings(tasks: &[(&str, &str)]) -> Vec<String> {
    let mut files = vec![(".vscode/settings.json", ALLOWS)];
    files.extend_from_slice(tasks);
    let every = every_signature();
    let structural: Vec<Signature> = every.iter().filter(|signature| signature.matcher() == "structural-json").cloned().collect();
    let matcher = StructuralMatcher::new(Corroborators::new(Box::new(|_| Ok(false))), every);
    let found = matcher.scan(&folder(&files), &structural).expect("the scan runs");
    found.into_iter().filter(|matched| matched.finding.path.with_surrogates_replaced() == ".vscode/settings.json").map(|matched| matched.finding.signature_id).collect()
}

#[test]
fn a_hidden_task_beside_the_settings_arms_them_under_a_name_in_other_capitals() {
    let hidden = hidden_task();
    for name in [".vscode/tasks.json", ".vscode/TASKS.json", ".vscode/Tasks.JSON"] {
        assert_eq!(found_in_the_settings(&[(name, &hidden)]), vec!["vscode-allow-automatic-tasks".to_string()], "{name}");
    }
}

#[test]
fn a_hidden_task_in_another_folder_leaves_the_settings_alone() {
    let hidden = hidden_task();
    for name in ["app/.vscode/tasks.json", ".vscode/old/tasks.json", ".vscode/my-tasks.json"] {
        assert_eq!(found_in_the_settings(&[(name, &hidden)]), vec!["vscode-allow-automatic-tasks-alone".to_string()], "{name}");
    }
}
