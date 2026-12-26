//! Keeps each choice the operator made, for the document `--json` prints.

use saw_act::fix::arrival_questions::Asking;
use saw_model::fix_report::questions::{Answer, Question, Resolver, UNANSWERED};
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde_json::{Value, json};

/// Asks through another resolver and keeps each answered choice.
pub struct ChoicesMade<'a> {
    asking: Box<dyn Resolver + 'a>,
    made: Vec<Value>,
}

impl<'a> ChoicesMade<'a> {
    /// Keep the choices made through this resolver.
    pub fn new(asking: Box<dyn Resolver + 'a>) -> Self {
        ChoicesMade { asking, made: Vec::new() }
    }

    /// List each choice made, in the order it was made.
    pub fn made(&self) -> &[Value] {
        &self.made
    }
}

impl Resolver for ChoicesMade<'_> {
    fn resolve(&mut self, question: &Question) -> Answer {
        let answer = self.asking.resolve(question);
        let made = match (question, &answer) {
            (Question::Delivery(asked), Answer::Delivery(given)) if given.action != UNANSWERED => Some(json!({"kind": "delivery", "commit": asked.commit, "action": given.action, "chosen": given.chosen.iter().map(SurrogateText::with_surrogates_replaced).collect::<Vec<_>>()})),
            (Question::Dependency(asked), Answer::Dependency(given)) if given.action != UNANSWERED => Some(json!({"kind": "package", "name": asked.name, "action": given.action})),
            (Question::Finding(item), Answer::Finding(given)) => Some(json!({"kind": "file", "path": item.path.with_surrogates_replaced(), "action": given.action})),
            _ => None,
        };
        self.made.extend(made);
        answer
    }
}

/// Asks through the run's own questions, for fix parts built beside the run's.
pub struct AskedThroughTheRun<'a>(pub Asking<'a>);

impl Resolver for AskedThroughTheRun<'_> {
    fn resolve(&mut self, question: &Question) -> Answer {
        self.0.borrow_mut().resolve(question)
    }
}
