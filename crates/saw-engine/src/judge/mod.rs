//! Judges what an examination of one subject found: leaves out what the allowlist accepts, grades
//! and routes each finding, orders them, and says what the examination did not cover.

mod allowlist;
mod checkout;
mod grading;
mod judgement;
mod notes;
mod result;
mod scope_gaps;

use std::cmp::Ordering;
use std::collections::HashMap;

use saw_detect::signatures::Signature;
use saw_model::finding::Finding;
use saw_model::judgement::{Gap, GapKind, Source};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

pub use allowlist::unread_rule_notes;
pub use checkout::{CheckoutEvidence, KeptCopy, RepositoryEvidence};
pub use judgement::Judgement;
pub use scope_gaps::{NOTHING_TO_READ, OUT_OF_TIME};

/// What an examination of one subject found, before it is judged.
#[derive(Debug, Clone, PartialEq)]
pub struct Evidence {
    pub target: String,
    pub source: Source,
    pub by_matcher: HashMap<String, Vec<Finding>>,
    pub matcher_order: Vec<String>,
    pub read_errors: Vec<String>,
    pub coverage_notes: Vec<String>,
    pub merges_left_unchecked: Vec<String>,
    pub checkout: Option<CheckoutEvidence>,
    /// Whether the deadline stopped the examination before it ended.
    pub out_of_time: bool,
    /// What the request narrowed the reading to, each part of the subject it named.
    pub narrowed_to: Vec<String>,
    /// The commit a reading of only the later changes starts from.
    pub changes_since: Option<String>,
}

/// Judge one subject. Takes what its examination found, the allowlist rules and every signature.
/// Returns the judgement.
pub fn judge(evidence: Evidence, allowlist: &[Value], signatures: &[&Signature]) -> Judgement {
    let grades = grading::Grades::of(signatures);
    let mut judgement = Judgement::of(evidence.target, evidence.source);
    for name in &evidence.matcher_order {
        for finding in evidence.by_matcher.get(name).into_iter().flatten() {
            if !allowlist::allowed(finding, allowlist) {
                grades.route(finding.clone(), &mut judgement);
            }
        }
    }
    judgement.findings.sort_by(most_severe_first);
    judgement.advisories.sort_by(most_severe_first);
    if evidence.out_of_time {
        judgement.ran_out_of_time();
    }
    judgement.coverage.narrowed_to = evidence.narrowed_to;
    judgement.coverage.changes_since = evidence.changes_since;
    if !evidence.read_errors.is_empty() {
        judgement.coverage.gaps.push(Gap { kind: GapKind::Unreadable, detail: notes::unreadable(&evidence.read_errors) });
    }
    judgement.read_errors = evidence.read_errors;
    let mut merges: Vec<String> = Vec::new();
    for merge in evidence.merges_left_unchecked {
        if !merges.contains(&merge) {
            merges.push(merge);
        }
    }
    if !merges.is_empty() {
        let joined = merges.join("; ");
        judgement.coverage.gaps.push(Gap { kind: GapKind::Unchecked, detail: joined.clone() });
        judgement.merges_left_unchecked = Some(joined);
    }
    judgement.notes.extend(evidence.coverage_notes.into_iter().map(SurrogateText::from));
    for note in unread_rule_notes(allowlist).into_iter().map(SurrogateText::from) {
        if !judgement.notes.contains(&note) {
            judgement.notes.push(note);
        }
    }
    if let Some(note) = notes::payload_merge_note(&judgement.findings) {
        judgement.notes.push(note.into());
    }
    if let Some(note) = notes::payload_commit_note(&judgement.findings) {
        judgement.notes.push(note.into());
    }
    if let Some(found) = evidence.checkout {
        checkout::judge_checkout(found, &mut judgement);
    }
    judgement
}

fn most_severe_first(first: &Finding, second: &Finding) -> Ordering {
    second.severity.cmp(&first.severity).then_with(|| first.path.cmp(&second.path))
}
