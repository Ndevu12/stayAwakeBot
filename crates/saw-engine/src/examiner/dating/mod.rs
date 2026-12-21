//! Says when each finding in a repository went in, from the repository's own history.

mod committed;
mod history;
mod questions;
mod shapes;

use std::collections::BTreeSet;
use std::path::Path;

use saw_model::finding::{Finding, WentIn};
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};

use crate::examiner::local::GitAccess;
use history::History;

const NAMED_AT_MOST: usize = 5;

/// Date each finding from the history of the repository in a folder, or of the repository and
/// revision a copy in it stands for, and note each reason findings were left undated.
pub fn date_findings(findings: &mut [Finding], repo: &Path, access: GitAccess<'_>, stands_for: Option<(&Path, &str)>) -> Vec<SurrogateText> {
    let mut history = History::new(access, repo, stands_for);
    for finding in findings.iter_mut() {
        finding.went_in = Some(went_in(&mut history, finding));
    }
    let mut notes = Vec::new();
    if history.unasked > 0 {
        notes.push(format!("{} finding(s) have no date: there were too many to date in time.", history.unasked).into());
    }
    if history.unanswered > 0 {
        notes.push(format!("{} finding(s) have no date: git did not answer.", history.unanswered).into());
    }
    if history.not_asked > 0 {
        notes.push(format!(
            "{} finding(s) have no date: they are inside .git or their file name cannot be looked up in history.",
            history.not_asked
        )
        .into());
    }
    let undated = findings.iter().any(|finding| matches!(finding.went_in, Some(None)) && finding.commit_sha.is_none());
    if undated && history.is_shallow() {
        notes.push("Findings in files have no date: the clone is shallow, so its history is incomplete.".into());
    } else if !history.uncommitted.is_empty() {
        let files: Vec<&SurrogateText> = history.uncommitted.iter().collect();
        let mut note = SurrogateTextBuilder::default();
        note.push_str("Findings in files that differ from the last commit or were never committed have no date: ");
        for (at, file) in files.iter().take(NAMED_AT_MOST).enumerate() {
            if at > 0 {
                note.push_str(", ");
            }
            note.push_view(file.view());
        }
        if files.len() > NAMED_AT_MOST {
            note.push_str(&format!(" and {} more", files.len() - NAMED_AT_MOST));
        }
        note.push_str(".");
        notes.push(note.finish());
    }
    notes
}

fn went_in(history: &mut History<'_>, finding: &Finding) -> Option<WentIn> {
    if let Some(commit) = &finding.commit_sha {
        return history.of_commit(commit);
    }
    let reads: Vec<SurrogateText> = [finding.path.clone()]
        .into_iter()
        .chain(finding.related_paths.iter().map(SurrogateText::from))
        .chain(finding.payload_paths.iter().cloned())
        .chain(finding.also_reads.iter().cloned())
        .collect();
    let distinct: BTreeSet<&SurrogateText> = reads.iter().collect();
    match &finding.matched_text {
        Some(text) if distinct.len() == 1 && !text.is_empty() => history.of_text(&finding.path, text, finding.line),
        _ => history.of_files(&reads),
    }
}
