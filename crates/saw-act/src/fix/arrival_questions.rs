//! Puts the files a delivery commit added beside a removed payload to the operator, one question per delivery, and settles the answers.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use saw_git::history::GitRepo;
use saw_model::fix_report::questions::{Answer, ArrivedFile, DeliveryAnswer, DeliveryQuestion, KEEP, Question, Resolver, TAKE_OUT};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::arrival_decisions::{Decision, KEEP_DECISION, TAKE_OUT_DECISION};
use crate::remediation::delivery::files_naming;

/// The most deliveries put to the operator in one run.
pub const ASKED_PER_RUN: usize = 10;

/// One added file: its path and the blob it was added as.
pub type FileVersion = (SurrogateText, String);

/// The operator's answers for one run, none when nobody can be asked.
pub type Asking<'a> = &'a RefCell<dyn Resolver + 'a>;

/// What became of the files put to the operator: taken out, kept, or left undecided, with every delivery commit each one came in.
#[derive(Debug, Default)]
pub struct Settled {
    pub take_out: Vec<ArrivedFile>,
    pub kept: Vec<ArrivedFile>,
    pub undecided: Vec<DeliveryQuestion>,
    pub delivered_in: BTreeMap<FileVersion, Vec<String>>,
}

/// Read the keep or take-out answer about one delivery.
fn answer_for(resolver: Asking<'_>, question: &DeliveryQuestion) -> Option<DeliveryAnswer> {
    match resolver.borrow_mut().resolve(&Question::Delivery(question.clone())) {
        Answer::Delivery(answer) if answer.action == TAKE_OUT || answer.action == KEEP => Some(answer),
        _ => None,
    }
}

/// Every id of the delivery commit, then every other delivery that added the same file.
fn forms_of(question: &DeliveryQuestion, file: &ArrivedFile, added_by: &BTreeMap<FileVersion, BTreeSet<String>>) -> Vec<String> {
    let mut forms = question.forms();
    for commit in added_by.get(&(file.path.clone(), file.blob.clone())).into_iter().flatten() {
        if !forms.contains(commit) {
            forms.push(commit.clone());
        }
    }
    forms
}

/// Settle the answers to the first ten questions into the files taken out, kept and undecided.
pub fn settle(questions: &[DeliveryQuestion], resolver: Asking<'_>, added_by: &BTreeMap<FileVersion, BTreeSet<String>>) -> Settled {
    let mut settled = Settled::default();
    let mut taken: BTreeMap<SurrogateText, String> = BTreeMap::new();
    for (at, question) in questions.iter().enumerate() {
        let Some(answer) = (at < ASKED_PER_RUN).then(|| answer_for(resolver, question)).flatten() else {
            settled.undecided.push(question.clone());
            continue;
        };
        let chosen: BTreeSet<&String> = if answer.action == TAKE_OUT { answer.chosen.iter().collect() } else { BTreeSet::new() };
        let mut clashing = Vec::new();
        for file in &question.files {
            let version = (file.path.clone(), file.blob.clone());
            if !chosen.contains(&file.path.with_surrogates_replaced()) {
                settled.kept.push(file.clone());
            } else if taken.entry(file.path.clone()).or_insert_with(|| file.blob.clone()) != &file.blob {
                clashing.push(file.clone());
                continue;
            } else {
                settled.take_out.push(file.clone());
            }
            settled.delivered_in.insert(version, forms_of(question, file, added_by));
        }
        if !clashing.is_empty() {
            settled.undecided.push(DeliveryQuestion { files: clashing, ..question.clone() });
        }
    }
    settled
}

/// List what the operator answered as decisions kept between runs: the kept files, then those taken out.
pub fn decisions(settled: &Settled) -> Vec<Decision> {
    let decided = |file: &ArrivedFile, decision: &str| Decision {
        path: file.path.clone(),
        blob: file.blob.clone(),
        forms: settled.delivered_in.get(&(file.path.clone(), file.blob.clone())).cloned().unwrap_or_default(),
        decision: decision.to_string(),
    };
    settled.kept.iter().map(|file| decided(file, KEEP_DECISION)).chain(settled.take_out.iter().map(|file| decided(file, TAKE_OUT_DECISION))).collect()
}

/// Add to each question how many other files of the project mention each of its files, unchanged when the project could not be read in full.
pub fn with_mentions(repo: &GitRepo<'_>, questions: &[DeliveryQuestion]) -> Vec<DeliveryQuestion> {
    let paths: Vec<SurrogateText> = questions.iter().flat_map(|question| question.files.iter().map(|file| file.path.clone())).collect();
    let Some(naming) = files_naming(repo, &paths) else { return questions.to_vec() };
    questions
        .iter()
        .map(|question| {
            let own: BTreeSet<SurrogateText> = question.files.iter().map(|file| file.path.clone()).chain(question.removing.iter().cloned()).chain(question.changed.iter().map(SurrogateText::from)).collect();
            let counts: BTreeMap<String, usize> = question
                .files
                .iter()
                .filter_map(|file| naming.get(&file.path).map(|named| (file.path.with_surrogates_replaced(), named.difference(&own).count())))
                .collect();
            DeliveryQuestion { named_by: counts.into_iter().collect(), ..question.clone() }
        })
        .collect()
}
