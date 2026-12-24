#[path = "support/amend_repository.rs"]
mod amend_repository;
use amend_repository::{Repository, autorun_line, task_file};

const SETTINGS: &str = ".vscode/settings.json";
const TASKS: &str = ".vscode/tasks.json";

#[test]
fn own_settings_beside_clean_tasks_keep_their_line() {
    let settings = |tab: usize| format!("{{\n  \"editor.tabSize\": {tab},\n{}  \"files.eol\": \"\\n\"\n}}\n", autorun_line());
    let clean = r#"{"version": "2.0.0", "tasks": [{"label": "build", "type": "shell", "command": "make"}]}"#;
    let repository = Repository::new("own-line");
    repository.commit("my settings and tasks", &[(SETTINGS, &settings(2)), (TASKS, clean)]);
    repository.commit("worm", &[(TASKS, &task_file())]);
    repository.commit("my tasks again", &[(TASKS, clean)]);
    repository.commit("my next settings", &[(SETTINGS, &settings(8))]);
    let _ready = repository.rewritten();
    assert!(repository.text_at("main", SETTINGS).contains("allowAutomaticTasks"));
}
