//! Writes the sentences a judgement carries about what was not read and what history holds.

use std::collections::BTreeSet;

use saw_detect::matchers::git_history::COMMIT_PAYLOAD_VECTOR;
use saw_model::finding::{Finding, Remediation};

/// Name the paths a scan could not read. Takes the paths. Returns the sentence: how many, and the
/// first five in order.
pub(super) fn unreadable(names: &[String]) -> String {
    let unique: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    let shown: Vec<&str> = unique.iter().take(5).copied().collect();
    let more = if unique.len() > 5 { " …" } else { "" };
    format!("{} path(s) unreadable: {}{more}", unique.len(), shown.join(", "))
}

/// Say which commits wrote a known payload that only a rewrite of history takes out.
pub(super) fn payload_commit_note(findings: &[Finding]) -> Option<String> {
    let commits: BTreeSet<String> = findings
        .iter()
        .filter(|finding| finding.vector.as_deref() == Some(COMMIT_PAYLOAD_VECTOR))
        .filter_map(|finding| finding.commit_sha.as_deref().filter(|commit| !commit.is_empty()))
        .map(|commit| commit.chars().take(10).collect())
        .collect();
    if commits.is_empty() {
        return None;
    }
    let listed: Vec<&str> = commits.iter().map(String::as_str).collect();
    Some(format!(
        "{} commit(s) in this repository's history wrote a known payload: {}. Run `saw fix amend` to take them out.",
        commits.len(),
        listed.join(", ")
    ))
}

/// Say which merge commits carry a known payload that only a rewrite of history takes out. Takes
/// the findings. Returns the note, or None when there are none.
pub(super) fn payload_merge_note(findings: &[Finding]) -> Option<String> {
    let merges: BTreeSet<String> = findings
        .iter()
        .filter(|finding| finding.vector.as_deref() == Some("evil-merge") && finding.remediation == Remediation::Report)
        .filter_map(|finding| finding.commit_sha.as_deref().filter(|commit| !commit.is_empty()))
        .map(|commit| commit.chars().take(10).collect())
        .collect();
    if merges.is_empty() {
        return None;
    }
    let listed: Vec<&str> = merges.iter().map(String::as_str).collect();
    Some(format!(
        "{} merge commit(s) in this repository's history carry a known payload: {}. Run `saw fix amend` to take them out.",
        merges.len(),
        listed.join(", ")
    ))
}
