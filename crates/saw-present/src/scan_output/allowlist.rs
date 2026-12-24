//! What a report says of the operator's allowlist: where each accepted finding is, and the rules that matched nothing.

use saw_model::documents::scan::{AcceptedFinding, AllowlistRule, ScanDocument, TargetResult};
use saw_model::signature_words::SignatureWords;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::location::{Encode, location};
use super::safe::FIELD_LIMIT;
use super::words::what_it_is;

/// The most accepted findings listed for one target, and the most unused rules named.
const LISTED: usize = 20;
const NAMED: usize = 5;
/// How much of a commit id a rule is named by.
const COMMIT_SHOWN: usize = 12;

/// Head the section on the accepted findings.
pub fn heading(document: &ScanDocument) -> Option<String> {
    let count = document.accepted();
    (count > 0).then(|| format!("Accepted by your allowlist ({count}) — these do not count in the verdict"))
}

/// Write a line for each accepted finding of a target, the reason after it, and one for how many more there are.
pub fn accepted_lines(result: &TargetResult, words: &SignatureWords, encode: Encode) -> Vec<String> {
    let line = |accepted: &AcceptedFinding| {
        let finding = &accepted.finding;
        let reason = accepted.reason.as_deref().map(|reason| format!("  —  reason: {}", encode(&reason.into(), FIELD_LIMIT))).unwrap_or_default();
        format!("[{}]  {}  —  {}{reason}", finding.severity.name(), what_it_is(words, &finding.signature_id, &finding.category), location(finding, encode))
    };
    let more = result.accepted.len().saturating_sub(LISTED);
    let more = (more > 0).then(|| format!("and {more} more, in the --json report"));
    result.accepted.iter().take(LISTED).map(line).chain(more).collect()
}

/// Name the rules that matched nothing, None when each one accepted something.
pub fn unused_rules(document: &ScanDocument, encode: Encode) -> Option<String> {
    let rules = &document.unused_allowlist_rules;
    let more = rules.len().saturating_sub(NAMED);
    let named: Vec<String> = rules.iter().take(NAMED).map(|rule| named(rule, encode)).chain((more > 0).then(|| format!("{more} more, in the --json report"))).collect();
    let noun = if rules.len() == 1 { "rule" } else { "rules" };
    (!rules.is_empty()).then(|| format!("Allowlist {noun} that matched nothing in this scan: {}", named.join(", ")))
}

fn named(rule: &AllowlistRule, encode: Encode) -> String {
    let shown = |text: &str| encode(&SurrogateText::from(text), FIELD_LIMIT);
    let place = match (&rule.path_glob, &rule.commit) {
        (Some(glob), _) => format!(" in {}", shown(glob)),
        (None, Some(commit)) => format!(" in commit {}", shown(&commit.chars().take(COMMIT_SHOWN).collect::<String>())),
        (None, None) => String::new(),
    };
    let signature = if rule.signature.is_empty() { "no signature" } else { &rule.signature };
    format!("{}{place}", shown(signature))
}
