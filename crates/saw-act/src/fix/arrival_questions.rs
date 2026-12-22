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

/// Each added file mapped to the ids of every delivery that added it.
pub type AddedBy = BTreeMap<FileVersion, BTreeSet<String>>;

fn version_of(file: &ArrivedFile) -> FileVersion {
    (file.path.clone(), file.blob.clone())
}

/// Tells whether history after a delivery, named by its ids, still holds a file at a blob.
pub type Held<'h> = &'h dyn Fn(&[String], &SurrogateText, &str) -> bool;

/// Tells whether another step handles one version of a file.
pub type Handled<'h> = &'h dyn Fn(&SurrogateText, &str) -> bool;

/// Build the questions earlier runs recorded and nobody answered whose files history still holds, noting every delivery of each file and the files already put.
pub fn from_records(recorded: &[DeliveryQuestion], excluded: &BTreeSet<SurrogateText>, seen: &mut BTreeSet<FileVersion>, added_by: &mut AddedBy, held: Held<'_>, handled: Handled<'_>) -> Vec<DeliveryQuestion> {
    let mut out = Vec::new();
    for question in recorded {
        let wanted = |file: &&ArrivedFile| !excluded.contains(&file.path) && !handled(&file.path, &file.blob);
        for file in question.files.iter().filter(wanted) {
            added_by.entry(version_of(file)).or_default().extend(question.forms());
        }
        let forms = question.forms();
        let fresh: Vec<ArrivedFile> = question.files.iter().filter(wanted).filter(|file| !seen.contains(&version_of(file)) && held(&forms, &file.path, &file.blob)).cloned().collect();
        if !fresh.is_empty() {
            seen.extend(fresh.iter().map(version_of));
            out.push(DeliveryQuestion { files: fresh, ..question.clone() });
        }
    }
    out
}

/// Select the earlier decisions that answer a file of a delivery this run knows.
pub fn standing(decided: &[Decision], added_by: &AddedBy) -> BTreeMap<FileVersion, Decision> {
    decided
        .iter()
        .filter(|decision| added_by.get(&(decision.path.clone(), decision.blob.clone())).is_some_and(|known| decision.forms.iter().any(|form| known.contains(form))))
        .map(|decision| ((decision.path.clone(), decision.blob.clone()), decision.clone()))
        .collect()
}

/// Leave the decided files out of the questions, dropping a question left with none.
pub fn without(questions: Vec<DeliveryQuestion>, decided: &BTreeMap<FileVersion, Decision>) -> Vec<DeliveryQuestion> {
    questions
        .into_iter()
        .filter_map(|question| {
            let files: Vec<ArrivedFile> = question.files.iter().filter(|file| !decided.contains_key(&version_of(file))).cloned().collect();
            (!files.is_empty()).then(|| DeliveryQuestion { files, ..question })
        })
        .collect()
}

/// Keep in each recorded question only the files history still holds that the operator has not kept.
pub fn still_to_ask(recorded: &[DeliveryQuestion], kept: &BTreeSet<FileVersion>, held: Held<'_>) -> Vec<DeliveryQuestion> {
    recorded
        .iter()
        .map(|question| {
            let forms = question.forms();
            let files = question.files.iter().filter(|file| !kept.contains(&version_of(file)) && held(&forms, &file.path, &file.blob)).cloned().collect();
            DeliveryQuestion { files, ..question.clone() }
        })
        .collect()
}

/// Add to each question the ids a history rewrite gave its delivery commit.
pub fn remapped(recorded: &[DeliveryQuestion], mapping: &BTreeMap<String, String>) -> Vec<DeliveryQuestion> {
    recorded
        .iter()
        .map(|question| {
            let forms = question.forms();
            let mut known_as = question.known_as.clone();
            for new in forms.iter().filter_map(|commit| mapping.get(commit)).filter(|new| !forms.contains(new)) {
                if !known_as.contains(new) {
                    known_as.push(new.clone());
                }
            }
            DeliveryQuestion { known_as, ..question.clone() }
        })
        .collect()
}

/// Add to each decision the ids a history rewrite gave its delivery commits.
pub fn remapped_decisions(decided: &[Decision], mapping: &BTreeMap<String, String>) -> Vec<Decision> {
    decided
        .iter()
        .map(|decision| {
            let mut forms = decision.forms.clone();
            for new in decision.forms.iter().filter_map(|commit| mapping.get(commit)) {
                if !forms.contains(new) {
                    forms.push(new.clone());
                }
            }
            Decision { forms, ..decision.clone() }
        })
        .collect()
}
