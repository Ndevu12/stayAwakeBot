//! A resolver that gives a question put twice its first answer, the second pass asking nothing again.

use std::collections::BTreeMap;

use saw_model::fix_report::questions::{Answer, Question, Resolver};

use crate::fix::arrival_questions::Asking;

/// Asks the operator once per question and remembers the answer.
pub struct Remembering<'r> {
    asking: Asking<'r>,
    answers: BTreeMap<String, Answer>,
}

impl<'r> Remembering<'r> {
    /// Remember the answers the operator gives through `asking`.
    pub fn new(asking: Asking<'r>) -> Remembering<'r> {
        Remembering { asking, answers: BTreeMap::new() }
    }
}

impl Resolver for Remembering<'_> {
    fn resolve(&mut self, question: &Question) -> Answer {
        let key = format!("{question:?}");
        if let Some(answer) = self.answers.get(&key) {
            return answer.clone();
        }
        let answer = self.asking.borrow_mut().resolve(question);
        self.answers.insert(key, answer.clone());
        answer
    }
}
