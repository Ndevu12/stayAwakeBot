//! Writes each `--ask=jsonl` question in one JSON line on the error stream and reads each answer from the input.

use std::io::{BufRead, Write};

use saw_model::fix_report::questions::{Answer, DeliveryAnswer, DeliveryQuestion, DependencyAnswer, DependencyQuestion, KEEP, Question, REMOVE, RESTORE, Resolution, Resolver, SUPPLY, TAKE_OUT, UncertainItem};
use saw_platform::random::fill_random;
use saw_utils::encodings::hex::lower_hex;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::writing::{Style, to_string};
use serde::Serialize;
use serde_json::{Map, Value};

use super::json_question_shapes::{AskEvent, delivery_asked, file_asked, package_asked};
use super::supplied_file::read_supplied_file;

const TRIES: usize = 3;

/// Puts questions to a program on its streams.
pub struct JsonQuestions<R: BufRead, W: Write> {
    answers: R,
    questions: W,
}

impl<R: BufRead, W: Write> JsonQuestions<R, W> {
    /// Ask on these streams: answers read from the first, questions written to the second.
    pub fn new(answers: R, questions: W) -> Self {
        JsonQuestions { answers, questions }
    }

    /// Write the question and read its accepted answer, up to three tries.
    fn exchange<Q: Serialize>(&mut self, question: Q, accept: &dyn Fn(&Map<String, Value>) -> bool) -> Option<Map<String, Value>> {
        let id = question_id()?;
        let line = to_string(&AskEvent::new(&id, question), Style::LINE_KEEPING_NON_ASCII).ok()?;
        for _ in 0..TRIES {
            writeln!(self.questions, "{line}").ok()?;
            self.questions.flush().ok()?;
            let mut read = Vec::new();
            if self.answers.read_until(b'\n', &mut read).ok()? == 0 {
                return None;
            }
            let text = String::from_utf8(read).ok()?;
            let Ok(Value::Object(answer)) = serde_json::from_str::<Value>(&text) else { continue };
            if answer.get("id").and_then(Value::as_str) == Some(id.as_str()) && answer.get("action").is_some_and(Value::is_string) && accept(&answer) {
                return Some(answer);
            }
        }
        None
    }

    /// Read the answer about one delivery.
    fn delivery(&mut self, question: &DeliveryQuestion) -> DeliveryAnswer {
        let accept = |answer: &Map<String, Value>| match action_of(answer) {
            KEEP => true,
            TAKE_OUT => answer.get("chosen").and_then(Value::as_array).is_some_and(|chosen| !chosen.is_empty() && chosen.iter().all(|path| path.as_str().is_some_and(|path| the_one_file(question, path).is_some()))),
            _ => false,
        };
        let Some(answer) = self.exchange(delivery_asked(question), &accept) else { return DeliveryAnswer::default() };
        if action_of(&answer) == KEEP {
            return DeliveryAnswer { action: KEEP.into(), chosen: Vec::new() };
        }
        let mut chosen: Vec<SurrogateText> = Vec::new();
        for path in answer["chosen"].as_array().into_iter().flatten().filter_map(Value::as_str).filter_map(|path| the_one_file(question, path)) {
            if !chosen.contains(path) {
                chosen.push(path.clone());
            }
        }
        DeliveryAnswer { action: TAKE_OUT.into(), chosen }
    }

    /// Read the answer about one uncertain file, keeping it on giving up.
    fn file(&mut self, item: &UncertainItem) -> Resolution {
        let accept = |answer: &Map<String, Value>| match action_of(answer) {
            REMOVE | KEEP => true,
            RESTORE => item.restore_candidate.is_some(),
            SUPPLY => item.keep_content && answer.get("path").and_then(Value::as_str).is_some_and(|path| read_supplied_file(path).is_some()),
            _ => false,
        };
        let Some(answer) = self.exchange(file_asked(item), &accept) else { return Resolution::default() };
        match action_of(&answer) {
            REMOVE => Resolution { action: REMOVE.into(), ..Resolution::default() },
            RESTORE => Resolution { action: RESTORE.into(), restore: item.restore_candidate.clone(), supply: None },
            SUPPLY => Resolution { action: SUPPLY.into(), restore: None, supply: answer.get("path").and_then(Value::as_str).and_then(read_supplied_file) },
            _ => Resolution::default(),
        }
    }

    /// Read the answer about one known-malicious package.
    fn package(&mut self, question: &DependencyQuestion) -> DependencyAnswer {
        let accept = |answer: &Map<String, Value>| matches!(action_of(answer), KEEP | TAKE_OUT);
        self.exchange(package_asked(question), &accept).map_or_else(DependencyAnswer::default, |answer| DependencyAnswer { action: action_of(&answer).to_string() })
    }
}

impl<R: BufRead, W: Write> Resolver for JsonQuestions<R, W> {
    fn resolve(&mut self, question: &Question) -> Answer {
        match question {
            Question::Finding(item) => Answer::Finding(self.file(item)),
            Question::Delivery(asked) => Answer::Delivery(self.delivery(asked)),
            Question::Dependency(asked) => Answer::Dependency(self.package(asked)),
        }
    }
}

/// Find the one file a delivery shows under this name, None when it shows none or several.
fn the_one_file<'q>(question: &'q DeliveryQuestion, shown: &str) -> Option<&'q SurrogateText> {
    let mut named = question.files.iter().map(|file| &file.path).filter(|path| path.with_surrogates_replaced() == shown);
    named.next().filter(|found| named.all(|other| other == *found))
}

/// The action an accepted answer names.
fn action_of(answer: &Map<String, Value>) -> &str {
    answer.get("action").and_then(Value::as_str).unwrap_or_default()
}

/// A fresh random question id, written as thirty-two hex digits.
fn question_id() -> Option<String> {
    let mut bytes = [0u8; 16];
    fill_random(&mut bytes).ok()?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Some(lower_hex(&bytes))
}
