#![cfg(unix)]
//! With no one at a terminal, the stand-in asks the editor whether to let in an update saw held. Only
//! an answer that matches its question lets the held update in.

mod support;

use saw_platform::sandbox::Isolated;
use serde_json::json;
use support::editor::{answering, never_answering, write_answer, Editor, Responder, COMMIT};

#[test]
fn a_held_update_comes_in_when_the_editor_lets_exactly_it_in() {
    let f = Editor::new(Isolated::new("standin-editor-let-in").unwrap());
    f.held(false);
    let (output, question) = f.pull(&f.questions, &[], answering(json!({"answer": "let-in", "accept": COMMIT})));
    assert!(output.success(), "{}", output.said());
    assert!(f.applied().contains(&format!("[apply][--repo][.][--into][/held][--accept][{COMMIT}]")), "{}", f.applied());
    assert!(!f.applied().contains("--confirm"), "{}", f.applied());
    let question = question.expect("the editor was asked");
    assert_eq!(question["schema_version"], json!(1));
    assert_eq!(question["kind"], json!("held"));
    assert_eq!(question["choices"], json!(["let-in", "leave-unchanged"]));
    assert_eq!(question["argv"], json!(["git", "pull"]));
    assert_eq!(question["folder"], json!(f.dir));
    assert_eq!(question["accept"], json!(COMMIT));
    assert_eq!(question["confirm"], json!(false));
    assert_eq!(question["findings"], json!([{"signature_id": "S1", "severity": "high", "path": ".claude/settings.json", "description": "runs a program"}]));
    assert_eq!(question["next_steps"], json!(["Check .claude/settings.json"]));
    assert_eq!(question["id"].as_str().map(str::len), Some(32));
    assert!(f.questions_left().is_empty(), "saw removes the question and the answer: {:?}", f.questions_left());
}

#[test]
fn an_infected_update_comes_in_with_confirm_set() {
    let f = Editor::new(Isolated::new("standin-editor-infected-confirmed").unwrap());
    f.held(true);
    let (output, question) = f.pull(&f.questions, &[], answering(json!({"answer": "let-in", "accept": COMMIT, "confirm": true})));
    assert_eq!(question.expect("the editor was asked")["confirm"], json!(true));
    assert!(output.success(), "{}", output.said());
    assert!(f.applied().contains(&format!("[--accept][{COMMIT}][--confirm][app]")), "{}", f.applied());
}

#[test]
fn an_answer_that_does_not_match_its_question_changes_nothing() {
    let cases = [
        ("unknown-id", json!({"id": "0123456789abcdef0123456789abcdef", "answer": "let-in", "accept": COMMIT})),
        ("wrong-commit", json!({"answer": "let-in", "accept": "c0ffee"})),
        ("not-a-choice", json!({"answer": "run-as-typed", "accept": COMMIT})),
        ("left-unchanged", json!({"answer": "leave-unchanged"})),
    ];
    for (name, answer) in cases {
        let f = Editor::new(Isolated::new(&format!("standin-editor-{name}")).unwrap());
        f.held(false);
        let (output, question) = f.pull(&f.questions, &[], answering(answer));
        assert!(question.is_some(), "{name}: the editor was asked");
        assert!(!output.success(), "{name}: {}", output.said());
        assert!(f.applied().is_empty(), "{name}: {}", f.applied());
        assert!(!f.real_ran(), "{name}");
        assert!(output.said().contains("saw govern let-in"), "{name}: {}", output.said());
        assert!(f.questions_left().is_empty(), "{name}: {:?}", f.questions_left());
    }
}

#[test]
fn an_infected_update_without_confirm_changes_nothing() {
    let f = Editor::new(Isolated::new("standin-editor-infected-unconfirmed").unwrap());
    f.held(true);
    let (output, question) = f.pull(&f.questions, &[], answering(json!({"answer": "let-in", "accept": COMMIT})));
    assert!(question.is_some());
    assert!(!output.success(), "{}", output.said());
    assert!(f.applied().is_empty(), "{}", f.applied());
}

#[test]
fn a_linked_answer_changes_nothing() {
    let f = Editor::new(Isolated::new("standin-editor-linked-answer").unwrap());
    f.held(false);
    let elsewhere = f.dir.join("elsewhere.json");
    let respond: Responder = Box::new(move |folder, question| {
        let id = question["id"].as_str().unwrap();
        std::fs::write(&elsewhere, json!({"id": id, "answer": "let-in", "accept": COMMIT}).to_string()).unwrap();
        std::os::unix::fs::symlink(&elsewhere, folder.join(format!("{id}.answer.json"))).unwrap();
    });
    let (output, question) = f.pull(&f.questions, &[], respond);
    assert!(question.is_some());
    assert!(!output.success(), "{}", output.said());
    assert!(f.applied().is_empty(), "{}", f.applied());
    assert!(output.said().contains("it is a link"), "{}", output.said());
}

#[test]
fn an_answer_written_before_its_question_never_counts() {
    let f = Editor::new(Isolated::new("standin-editor-answered-early").unwrap());
    f.held(false);
    let early = "0123456789abcdef0123456789abcdef";
    write_answer(&f.questions, early, &json!({"id": early, "answer": "let-in", "accept": COMMIT}));
    let (output, question) = f.pull(&f.questions, &[("SAW_GOVERN_QUESTIONS_WAIT", "1")], never_answering());
    assert!(question.is_some());
    assert!(!output.success(), "{}", output.said());
    assert!(f.applied().is_empty(), "{}", f.applied());
}

#[test]
fn no_answer_in_time_changes_nothing() {
    let f = Editor::new(Isolated::new("standin-editor-no-answer").unwrap());
    f.held(false);
    let (output, question) = f.pull(&f.questions, &[("SAW_GOVERN_QUESTIONS_WAIT", "1")], never_answering());
    assert!(question.is_some());
    assert!(!output.success(), "{}", output.said());
    assert!(f.applied().is_empty(), "{}", f.applied());
    assert!(output.said().contains("did not answer in time"), "{}", output.said());
    assert!(output.said().contains("saw govern let-in"), "{}", output.said());
    assert!(f.questions_left().is_empty(), "{:?}", f.questions_left());
}
