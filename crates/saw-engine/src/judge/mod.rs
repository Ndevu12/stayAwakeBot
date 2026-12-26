//! Judges what an examination of one subject found: sets apart what the allowlist accepts, grades
//! and routes each finding, orders them, and says what the examination did not cover.

mod allowlist;
mod branches;
mod checkout;
mod grading;
mod judgement;
mod notes;
mod result;
mod scope_gaps;

use std::cmp::Ordering;
use std::collections::HashMap;

use saw_detect::signatures::Signature;
use saw_model::documents::scan::AcceptedFinding;
use saw_model::finding::Finding;
use saw_model::judgement::{Gap, GapKind, Source};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

pub use branches::first_of;
pub use allowlist::{accepts_at_its_file, unread_rule_notes, unused_rules};
pub use checkout::{CheckoutEvidence, KeptCopy, RepositoryEvidence};
pub use judgement::Judgement;
pub use scope_gaps::{NOTHING_TO_READ, OUT_OF_TIME};

/// What an examination of one subject found, before it is judged.
#[derive(Debug, Clone, PartialEq)]
pub struct Evidence {
    pub target: SurrogateText,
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
    let mut judgement = Judgement::of(evidence.target, evidence.source);
    let found: Vec<Finding> = evidence.matcher_order.iter().flat_map(|name| evidence.by_matcher.get(name).into_iter().flatten().cloned()).collect();
    if evidence.out_of_time {
        judgement.ran_out_of_time();
    }
    judgement.coverage.narrowed_to = evidence.narrowed_to;
    judgement.coverage.changes_since = evidence.changes_since;
    judge_later(&mut judgement, Later { findings: found, read_errors: evidence.read_errors, notes: evidence.coverage_notes }, allowlist, signatures);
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
    if let Some(found) = evidence.checkout {
        checkout::judge_checkout(found, &mut judgement);
    }
    judgement
}

/// What a step after the examination found: its findings, what it could not read and its notes.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Later {
    pub findings: Vec<Finding>,
    pub read_errors: Vec<String>,
    pub notes: Vec<String>,
}

/// Add what a step found to a judgement, graded, routed and ordered as `judge` does, the verdict already judged kept.
pub fn judge_later(judgement: &mut Judgement, later: Later, allowlist: &[Value], signatures: &[&Signature]) {
    let grades = grading::Grades::of(signatures);
    for finding in later.findings {
        let (rules, reason) = allowlist::accepting(&finding, allowlist);
        if rules.is_empty() {
            grades.route(finding, judgement);
        } else {
            judgement.accepted.push(AcceptedFinding { finding: grades.graded(finding), reason, rules });
        }
    }
    judgement.accepted.sort_by(|first, second| most_severe_first(&first.finding, &second.finding));
    judgement.findings.sort_by(most_severe_first);
    judgement.advisories.sort_by(most_severe_first);
    if !later.read_errors.is_empty() {
        judgement.read_errors.extend(later.read_errors);
        let detail = notes::unreadable(&judgement.read_errors);
        match judgement.coverage.gaps.iter_mut().find(|gap| gap.kind == GapKind::Unreadable) {
            Some(gap) => gap.detail = detail,
            None => judgement.coverage.gaps.push(Gap { kind: GapKind::Unreadable, detail }),
        }
    }
    judgement.notes.extend(later.notes.into_iter().map(SurrogateText::from));
    let rule_notes = unread_rule_notes(allowlist).into_iter();
    let payload_notes = [notes::payload_merge_note(&judgement.findings), notes::payload_commit_note(&judgement.findings)].into_iter().flatten();
    for note in rule_notes.chain(payload_notes).map(SurrogateText::from) {
        if !judgement.notes.contains(&note) {
            judgement.notes.push(note);
        }
    }
}

fn most_severe_first(first: &Finding, second: &Finding) -> Ordering {
    second.severity.cmp(&first.severity).then_with(|| first.path.cmp(&second.path))
}

pub use notes::unreadable;
