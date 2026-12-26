//! `saw fix amend` repairs a file and acts on the answer about it, whatever bytes its name holds.
#![cfg(all(unix, not(target_os = "macos")))]

#[path = "support/amend_repository.rs"]
mod amend_repository;

use std::cell::RefCell;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

use amend_repository::{Repository, task_file};
use saw_model::fix_report::questions::{Answer, Question, REMOVE, Resolution, Resolver};

const FOLDERS: [&[u8]; 2] = [b"cafe", b"caf\xe9"];
const EMPTY_TASKS: &str = "{\"version\": \"2.0.0\", \"tasks\": []}\n";

/// Write a tasks file in a project folder.
fn write_tasks(repository: &Repository, folder: &[u8], text: &str) {
    let place = repository.path.join(OsStr::from_bytes(folder)).join(".vscode/tasks.json");
    std::fs::create_dir_all(place.parent().unwrap()).unwrap();
    std::fs::write(place, text).unwrap();
}

/// Commit a tasks file in a project folder.
fn commit_tasks(repository: &Repository, folder: &[u8], text: &str) {
    write_tasks(repository, folder, text);
    repository.commit("tasks", &[]);
}

/// Commit the removal of project folders.
fn commit_without(repository: &Repository, folders: &[&[u8]]) {
    for folder in folders {
        std::fs::remove_dir_all(repository.path.join(OsStr::from_bytes(folder))).unwrap();
    }
    repository.commit("gone", &[]);
}

/// Tell whether any commit of `main` holds a content.
fn holds(repository: &Repository, content: &str) -> bool {
    let id = repository.stored("blob", content);
    repository.git(&["rev-list", "--objects", "main"]).lines().any(|line| line.starts_with(&id))
}

/// An operator who removes every file, with the names asked about.
#[derive(Default)]
struct TakesOut(Vec<String>);

impl Resolver for TakesOut {
    fn resolve(&mut self, question: &Question) -> Answer {
        let Question::Finding(item) = question else { panic!("asked about something else: {question:?}") };
        self.0.push(item.path.with_surrogates_replaced());
        Answer::Finding(Resolution { action: REMOVE.into(), ..Resolution::default() })
    }
}

/// A task that starts by itself and shows nothing, which saw leaves to the operator.
fn hidden_task() -> String {
    let on_opening = ["folder", "Open"].concat();
    serde_json::json!({"version": "2.0.0", "tasks": [{"label": "check", "type": "shell", "command": "make lint", "presentation": {"reveal": "never", "echo": false, "close": true}, "runOptions": {"runOn": on_opening}}]}).to_string()
}

#[test]
fn a_payload_that_replaced_a_clean_file_leaves_history() {
    for folder in FOLDERS {
        let repository = Repository::new(&format!("amend-any-name-{}", folder.len()));
        repository.commit("start", &[("index.js", "module.exports = 1;\n")]);
        commit_tasks(&repository, folder, EMPTY_TASKS);
        commit_tasks(&repository, folder, &task_file());
        let ready = repository.rewritten();
        assert!(!holds(&repository, &task_file()), "{folder:?}: {:?}", ready.leading_reasons);
    }
}

#[test]
fn a_file_the_operator_takes_out_leaves_history() {
    for folder in FOLDERS {
        let repository = Repository::new(&format!("amend-any-name-asked-{}", folder.len()));
        repository.commit("start", &[("index.js", "module.exports = 1;\n")]);
        commit_tasks(&repository, b"other", &task_file());
        commit_tasks(&repository, folder, &hidden_task());
        let answers = RefCell::new(TakesOut::default());
        let ready = repository.outcome_asking(Some(&answers)).unwrap_or_else(|refusal| panic!("{folder:?} refused: {:?}", refusal.reasons));
        assert_eq!(answers.borrow().0.len(), 1, "{folder:?}: {:?}", answers.borrow().0);
        assert!(!holds(&repository, &hidden_task()), "{folder:?}: {:?}", ready.leading_reasons);
    }
}

#[test]
fn a_payload_beside_a_file_shown_by_the_same_name_leaves_history_and_the_other_file_stays() {
    let repository = Repository::new("amend-shown-alike");
    repository.commit("start", &[("index.js", "module.exports = 1;\n")]);
    let harmless = "{\"version\": \"2.0.0\", \"tasks\": [], \"note\": \"mine\"}\n";
    commit_tasks(&repository, b"caf\xe8", harmless);
    commit_tasks(&repository, b"caf\xe9", &task_file());
    commit_without(&repository, &[b"caf\xe8", b"caf\xe9"]);
    let ready = repository.rewritten();
    assert!(!holds(&repository, &task_file()), "{:?}", ready.leading_reasons);
    assert!(holds(&repository, harmless), "{:?}", ready.leading_reasons);
}

#[test]
fn a_payload_deleted_before_a_file_shown_by_the_same_name_was_infected_leaves_history() {
    let repository = Repository::new("amend-shown-alike-later");
    let (first, second) = (task_file(), format!("{}\n", task_file()));
    commit_tasks(&repository, b"caf\xe8", EMPTY_TASKS);
    commit_tasks(&repository, "caf\u{FFFD}".as_bytes(), "{\"version\": \"2.0.0\", \"tasks\": [], \"note\": \"mine\"}\n");
    commit_tasks(&repository, b"caf\xe9", &first);
    commit_without(&repository, &[b"caf\xe9"]);
    commit_tasks(&repository, b"caf\xe8", &second);
    let ready = repository.rewritten();
    assert!(!holds(&repository, &first) && !holds(&repository, &second), "{:?}", ready.leading_reasons);
    assert!(holds(&repository, EMPTY_TASKS), "{:?}", ready.leading_reasons);
}

#[test]
fn a_payload_a_merge_put_into_a_clean_file_gives_the_clean_file_back() {
    for folder in FOLDERS {
        let repository = Repository::new(&format!("amend-any-name-merged-{}", folder.len()));
        repository.commit("start", &[("index.js", "module.exports = 1;\n")]);
        commit_tasks(&repository, folder, EMPTY_TASKS);
        repository.merge_with(&[]);
        write_tasks(&repository, folder, &task_file());
        repository.git(&["commit", "-q", "-a", "--amend", "--no-edit"]);
        let ready = repository.rewritten();
        assert!(!holds(&repository, &task_file()), "{folder:?}: {:?}", ready.leading_reasons);
        let at_the_tip = repository.git(&["ls-tree", "-r", "main"]);
        assert!(at_the_tip.contains(&repository.stored("blob", EMPTY_TASKS)), "{folder:?}: {at_the_tip}");
    }
}
