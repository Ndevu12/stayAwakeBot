//! The editor controls are written only where read back, recorded, and given back from the record.

use std::fs;

use saw_act::editor_controls::{give_back, put_in_place, take_back, Correction, EditorHere, EditorRules};
use saw_model::editor_controls::EditorState;
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::Isolated;
use saw_utils::patterns::PatternError;

/// Rules that find one editor and ask only for automatic tasks to be off.
struct TasksOnly {
    editor: EditorHere,
}

impl EditorRules for TasksOnly {
    fn editors(&self) -> Vec<EditorHere> {
        vec![self.editor.clone()]
    }
    fn findings(&self, text: &str, _name: &str) -> Result<Vec<String>, PatternError> {
        Ok(if text.contains("\"off\"") { vec![] } else { vec!["editor-autotasks-on".into()] })
    }
    fn correction_for(&self, _finding: &str) -> Option<Correction> {
        Some(Correction { key: "task.allowAutomaticTasks".into(), correct: Some("\"off\"".into()), turns_off_entries: false })
    }
    fn approves_every_command(&self, _text: &str) -> Result<bool, PatternError> {
        Ok(false)
    }
    fn approved_commands(&self, _text: &str) -> Result<Vec<String>, PatternError> {
        Ok(vec![])
    }
    fn dangerous_commands(&self, _text: &str) -> Result<Vec<String>, PatternError> {
        Ok(vec![])
    }
}

const ON: &str = "{\n  // mine\n  \"task.allowAutomaticTasks\": \"on\"\n}\n";

#[test]
fn a_correction_is_written_recorded_and_given_back() {
    let sandbox = Isolated::new("editor-controls").unwrap();
    let settings = sandbox.file("home/.config/Code/User/settings.json", ON.as_bytes()).unwrap();
    let stores = Stores::new(sandbox.sandbox().env());
    let rules = TasksOnly { editor: EditorHere { name: "VS Code".into(), settings: settings.clone() } };
    let done = put_in_place(&rules, &stores).unwrap();
    assert_eq!(done.outcomes[0].state, EditorState::Corrected);
    assert_eq!(fs::read_to_string(&settings).unwrap(), ON.replace("\"on\"", "\"off\""));
    assert!(fs::read_to_string(stores.editor_changes()).unwrap().contains("\"was\": \"\\\"on\\\"\""));
    let back = give_back(&stores).unwrap();
    assert!(back.done());
    assert_eq!(fs::read_to_string(&settings).unwrap(), ON);
    assert_eq!(fs::read_to_string(stores.editor_controls_given_back()).unwrap(), "given back\n");
    assert_eq!(fs::read_to_string(stores.editor_changes()).unwrap(), "{\"version\": 1, \"entries\": []}");
    assert_eq!(put_in_place(&rules, &stores).unwrap().outcomes[0].state, EditorState::Corrected);
    assert!(!stores.editor_controls_given_back().exists());
}

#[cfg(unix)]
#[test]
fn a_settings_file_behind_a_link_is_not_written() {
    let sandbox = Isolated::new("editor-controls-link").unwrap();
    let real = sandbox.file("dotfiles/settings.json", ON.as_bytes()).unwrap();
    let settings = sandbox.path("home/.config/Code/User/settings.json").unwrap();
    std::os::unix::fs::symlink(&real, &settings).unwrap();
    let stores = Stores::new(sandbox.sandbox().env());
    let rules = TasksOnly { editor: EditorHere { name: "VS Code".into(), settings } };
    let done = put_in_place(&rules, &stores).unwrap();
    assert_eq!(done.outcomes[0].state, EditorState::NotWritten);
    assert!(!done.settled());
    assert_eq!(fs::read_to_string(&real).unwrap(), ON);
}

#[test]
fn a_record_that_cannot_be_read_is_never_acted_on() {
    let sandbox = Isolated::new("editor-controls-record").unwrap();
    let stores = Stores::new(sandbox.sandbox().env());
    fs::create_dir_all(stores.editor_changes().parent().unwrap()).unwrap();
    fs::write(stores.editor_changes(), "{not json").unwrap();
    let back = take_back(&stores).unwrap();
    assert!(back.unreadable_record && !back.done());
    assert_eq!(fs::read_to_string(stores.editor_changes()).unwrap(), "{not json");
}
