//! Writes each `--ask=jsonl` question in one JSON line on the error stream and reads each answer from the input.

use std::io::{BufRead, Write};

use saw_model::fix_report::questions::{Answer, DeliveryAnswer, DeliveryQuestion, DependencyAnswer, DependencyQuestion, KEEP, Question, Resolution, Resolver, TAKE_OUT, UNANSWERED};
use saw_platform::random::fill_random;
use saw_utils::encodings::hex::lower_hex;
use saw_utils::json::writing::{Style, to_string};
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::json_question_shapes::{AskEvent, delivery_asked, package_asked};

const TRIES: usize = 3;

/// Puts questions to a program on its streams and keeps each choice it made.
pub struct JsonQuestions<R: BufRead, W: Write> {
    answers: R,
    questions: W,
    made: Vec<Value>,
}

impl<R: BufRead, W: Write> JsonQuestions<R, W> {
    /// Ask on these streams: answers read from the first, questions written to the second.
    pub fn new(answers: R, questions: W) -> Self {
        JsonQuestions { answers, questions, made: Vec::new() }
    }

    /// List each choice made, in the order it was made.
    pub fn made(&self) -> &[Value] {
        &self.made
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
        let offered: Vec<String> = question.files.iter().map(|file| file.path.with_surrogates_replaced()).collect();
        let accept = |answer: &Map<String, Value>| match action_of(answer) {
            KEEP => true,
            TAKE_OUT => answer.get("chosen").and_then(Value::as_array).is_some_and(|chosen| !chosen.is_empty() && chosen.iter().all(|path| path.as_str().is_some_and(|path| offered.iter().any(|offer| offer == path)))),
            _ => false,
        };
        let Some(answer) = self.exchange(delivery_asked(question), &accept) else { return DeliveryAnswer::default() };
        if action_of(&answer) == KEEP {
            return DeliveryAnswer { action: KEEP.into(), chosen: Vec::new() };
        }
        let mut chosen: Vec<String> = Vec::new();
        for path in answer["chosen"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            if !chosen.iter().any(|known| known == path) {
                chosen.push(path.to_string());
            }
        }
        DeliveryAnswer { action: TAKE_OUT.into(), chosen }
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
            Question::Delivery(asked) => {
                let answer = self.delivery(asked);
                if answer.action != UNANSWERED {
                    self.made.push(json!({"kind": "delivery", "commit": asked.commit, "action": answer.action, "chosen": answer.chosen}));
                }
                Answer::Delivery(answer)
            }
            Question::Dependency(asked) => {
                let answer = self.package(asked);
                if answer.action != UNANSWERED {
                    self.made.push(json!({"kind": "package", "name": asked.name, "action": answer.action}));
                }
                Answer::Dependency(answer)
            }
            Question::Finding(_) => Answer::Finding(Resolution::default()),
        }
    }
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
