#![cfg(unix)]
//! After an update is let in, the stand-in reads what `saw govern apply` answered and says in one
//! line what became of the update, never handing the answer's document to the person.

mod support;

use saw_platform::sandbox::Isolated;
use serde_json::json;
use support::editor::{answering, Editor, COMMIT};

#[test]
fn an_update_let_in_is_named_in_one_line_and_no_document_is_shown() {
    let f = Editor::new(Isolated::new("standin-editor-let-in-said").unwrap());
    f.held(false);
    f.applies(r#"{"schema_version": 1, "applied": true, "outcome": "brought_in", "next_steps": ["Review what came in."]}"#, 0);
    let (output, _) = f.pull(&f.questions, &[], answering(json!({"answer": "let-in", "accept": COMMIT})));
    assert!(output.success(), "{}", output.said());
    assert!(output.said().contains("saw: let this update in; the folder has it now."), "{}", output.said());
    let shown = String::from_utf8_lossy(&output.stdout).into_owned() + &output.said();
    assert!(!shown.contains("\"applied\"") && !shown.contains("schema_version"), "{shown}");
}

#[test]
fn an_update_apply_kept_out_says_why_and_that_the_folder_is_unchanged() {
    let f = Editor::new(Isolated::new("standin-editor-let-in-refused").unwrap());
    f.held(false);
    f.applies(r#"{"schema_version": 1, "applied": false, "outcome": "busy", "reason": "another saw run is using this holding folder"}"#, 4);
    let (output, _) = f.pull(&f.questions, &[], answering(json!({"answer": "let-in", "accept": COMMIT})));
    assert_eq!(output.code, Some(4), "{}", output.said());
    assert!(output.said().contains("saw: did not let this update in: another saw run is using this holding folder; the folder is unchanged."), "{}", output.said());
    assert!(output.stdout.is_empty(), "{}", String::from_utf8_lossy(&output.stdout));
}

#[test]
fn an_apply_that_ends_without_an_answer_says_the_folder_may_have_changed() {
    let f = Editor::new(Isolated::new("standin-editor-let-in-unanswered").unwrap());
    f.held(false);
    f.applies("", 9);
    let (output, _) = f.pull(&f.questions, &[], answering(json!({"answer": "let-in", "accept": COMMIT})));
    assert_eq!(output.code, Some(9), "{}", output.said());
    assert!(output.said().contains("the folder may have changed; check it with git status."), "{}", output.said());
}
