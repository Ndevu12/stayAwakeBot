#![cfg(unix)]
//! With no one at a terminal, the stand-in asks the editor whether to run a command saw could not
//! check, and asks only through a questions folder it can trust. A decision made ahead comes first.

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use saw_platform::sandbox::Isolated;
use serde_json::json;
use support::editor::{answering, Editor, COMMIT};

#[test]
fn a_folder_saw_cannot_use_is_not_asked() {
    let f = Editor::new(Isolated::new("standin-editor-unusable").unwrap());
    let shared = f.dir.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o770)).unwrap();
    let in_a_repository = f.dir.join("repo").join("questions");
    fs::create_dir_all(f.dir.join("repo").join(".git")).unwrap();
    fs::create_dir(&in_a_repository).unwrap();
    fs::set_permissions(&in_a_repository, fs::Permissions::from_mode(0o700)).unwrap();
    let link = f.dir.join("link");
    std::os::unix::fs::symlink(&f.questions, &link).unwrap();
    let cases = [
        ("writable by its group", shared.clone(), "other users may write to it"),
        ("inside a repository", in_a_repository.clone(), "it lies inside a git repository"),
        ("a link", link.clone(), "it is a link"),
        ("relative", PathBuf::from("questions"), "it is not an absolute path"),
        ("missing", f.dir.join("missing"), "it does not exist"),
    ];
    f.held(false);
    for (name, folder, why) in cases {
        let (output, question) = f.pull(&folder, &[], answering(json!({"answer": "let-in", "accept": COMMIT})));
        assert!(question.is_none(), "{name}: saw does not ask through it");
        assert!(!output.success(), "{name}: {}", output.said());
        assert!(f.applied().is_empty(), "{name}: {}", f.applied());
        assert!(output.said().contains("not using the questions folder") && output.said().contains(why), "{name}: {}", output.said());
    }
}

#[test]
fn an_editor_runs_a_command_that_cannot_be_checked_as_typed() {
    let f = Editor::new(Isolated::new("standin-editor-run-as-typed").unwrap());
    f.cannot_check();
    let (output, question) = f.pull(&f.questions, &[], answering(json!({"answer": "run-as-typed"})));
    assert!(output.success(), "{}", output.said());
    assert!(f.real_ran(), "the command runs as typed: {}", output.said());
    assert_eq!(f.real_runs(), "-c protocol.file.allow=never pull\n", "a pull git names no destination for runs with git's local transport off: {}", output.said());
    assert!(f.scanned(), "the folder is scanned afterwards");
    let question = question.expect("the editor was asked");
    assert_eq!(question["kind"], json!("cannot-check"));
    assert_eq!(question["choices"], json!(["run-as-typed", "leave-unchanged"]));
    assert_eq!(question["reason"], json!("the repository has no remote to fetch from"));
    assert_eq!(question["checked"], json!(false));
    assert_eq!(question["argv"], json!(["git", "pull"]));
}

#[test]
fn an_editor_leaves_a_command_that_cannot_be_checked() {
    let f = Editor::new(Isolated::new("standin-editor-leave-unchanged").unwrap());
    f.cannot_check();
    let (output, question) = f.pull(&f.questions, &[], answering(json!({"answer": "leave-unchanged"})));
    assert!(question.is_some());
    assert_eq!(output.code, Some(2), "{}", output.said());
    assert!(!f.real_ran(), "the folder is left unchanged");
}

#[test]
fn a_decision_made_ahead_still_comes_first() {
    let f = Editor::new(Isolated::new("standin-editor-decided-ahead").unwrap());
    f.cannot_check();
    let (output, question) = f.pull(&f.questions, &[("SAW_GOVERN_DECISION", "leave-unchanged")], answering(json!({"answer": "run-as-typed"})));
    assert!(question.is_none(), "the editor is not asked");
    assert!(!output.success(), "{}", output.said());
    assert!(!f.real_ran());
}
