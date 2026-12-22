//! Tests that a program's answer takes out only a file its name tells apart from every other.

use std::cell::RefCell;
use std::io::{BufReader, Read, Write};
use std::rc::Rc;

use saw_cli::commands::fix::json_questions::JsonQuestions;
use saw_model::fix_report::questions::{Answer, ArrivedFile, DeliveryAnswer, DeliveryQuestion, Question, Resolver, TAKE_OUT, UNANSWERED};
use saw_utils::encodings::surrogate_escape::decoded;

/// The lines saw has written, read by the program that answers them.
#[derive(Clone, Default)]
struct Written(Rc<RefCell<Vec<u8>>>);

impl Write for Written {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Answers the last question with these names.
struct Program {
    written: Written,
    chosen: Vec<&'static str>,
}

impl Read for Program {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        let written = String::from_utf8(self.written.0.borrow().clone()).unwrap();
        let asked: serde_json::Value = serde_json::from_str(written.lines().last().unwrap()).unwrap();
        let answer = format!("{}\n", serde_json::json!({"id": asked["id"], "action": TAKE_OUT, "chosen": self.chosen}));
        into[..answer.len()].copy_from_slice(answer.as_bytes());
        Ok(answer.len())
    }
}

fn answered(chosen: &[&'static str]) -> DeliveryAnswer {
    let files = [&b"a\xe8.js"[..], b"a\xe9.js", b"b\xe9.js", b"c.js"].map(|name| ArrivedFile { path: decoded(name), blob: "1".repeat(40) });
    let question = DeliveryQuestion { commit: "a".repeat(40), files: files.to_vec(), ..DeliveryQuestion::default() };
    let written = Written::default();
    let program = Program { written: written.clone(), chosen: chosen.to_vec() };
    match JsonQuestions::new(BufReader::new(program), written).resolve(&Question::Delivery(question)) {
        Answer::Delivery(answer) => answer,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_name_that_tells_one_file_apart_takes_out_that_file() {
    let answer = answered(&["c.js", "b\u{fffd}.js", "c.js"]);
    assert_eq!((answer.action.as_str(), answer.chosen), (TAKE_OUT, vec![decoded(b"c.js"), decoded(b"b\xe9.js")]));
}

#[test]
fn a_name_two_files_share_is_not_an_answer() {
    let answer = answered(&["c.js", "a\u{fffd}.js"]);
    assert_eq!((answer.action.as_str(), answer.chosen), (UNANSWERED, Vec::new()));
}
