//! Says when each finding in a repository went in, from the repository's own history.

mod committed;
mod history;
mod questions;
mod shapes;

use std::collections::BTreeSet;
use std::path::Path;

use saw_model::finding::{Finding, WentIn};
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::examiner::local::GitAccess;
use history::History;

const NAMED_AT_MOST: usize = 5;

/// Date each finding from the repository's history: the commit a finding names, the commit that
/// added its matched text, or the last commit that changed a file it reads. Takes the findings, the
/// repository folder they were read from and the git to ask. Returns a note for each reason
/// findings were left undated.
pub fn date_findings(findings: &mut [Finding], repo: &Path, access: GitAccess<'_>) -> Vec<String> {
    let mut history = History::new(access, repo);
    for finding in findings.iter_mut() {
        finding.went_in = Some(went_in(&mut history, finding));
    }
    let mut notes = Vec::new();
    if history.unasked > 0 {
        notes.push(format!("{} finding(s) have no date: there were too many to date in time.", history.unasked));
    }
    if history.unanswered > 0 {
        notes.push(format!("{} finding(s) have no date: git did not answer.", history.unanswered));
    }
    if history.not_asked > 0 {
        notes.push(format!(
            "{} finding(s) have no date: they are inside .git or their file name cannot be looked up in history.",
            history.not_asked
        ));
    }
    let undated = findings.iter().any(|finding| matches!(finding.went_in, Some(None)) && finding.commit_sha.is_none());
    if undated && history.is_shallow() {
        notes.push("Findings in files have no date: the clone is shallow, so its history is incomplete.".to_string());
    } else if !history.uncommitted.is_empty() {
        let files: Vec<&String> = history.uncommitted.iter().collect();
        let mut named = files.iter().take(NAMED_AT_MOST).map(|file| file.as_str()).collect::<Vec<_>>().join(", ");
        if files.len() > NAMED_AT_MOST {
            named.push_str(&format!(" and {} more", files.len() - NAMED_AT_MOST));
        }
        notes.push(format!("Findings in files that differ from the last commit or were never committed have no date: {named}."));
    }
    notes
}

fn went_in(history: &mut History<'_>, finding: &Finding) -> Option<WentIn> {
    if let Some(commit) = &finding.commit_sha {
        return history.of_commit(commit);
    }
    let path = finding.shown_path().into_owned();
    let reads: Vec<String> =
        [path.clone()].into_iter().chain(finding.related_paths.iter().cloned()).chain(finding.payload_paths.iter().map(SurrogateText::with_surrogates_replaced)).chain(finding.also_reads.iter().cloned()).collect();
    let distinct: BTreeSet<&String> = reads.iter().collect();
    match &finding.matched_text {
        Some(text) if distinct.len() == 1 && !text.is_empty() => history.of_text(&path, text, finding.line),
        _ => history.of_files(&reads),
    }
}
