//! Finds each commit that is not a merge that wrote a known payload its parent's version of the file did not hold.

use std::collections::BTreeSet;

use saw_git::history::reads::HistoryReads;
use saw_git::merge::{HistoryError, Limits, first_chars};
use saw_model::finding::{Confidence, Finding, Remediation, Severity};
use saw_utils::program_text::decoded_text;

use super::HistoryNote;
use super::payload_check::MergePayloadCheck;
use crate::matchers::{FilePath, MatcherError, Target, finding_of};

/// How a commit's finding for a payload it wrote is told apart from a merge's.
pub const COMMIT_PAYLOAD_VECTOR: &str = "commit-payload";

/// Build a finding for each file version a commit wrote that holds a known payload its parent's version did not.
pub fn commit_payload_findings(history: &dyn HistoryReads, check: &MergePayloadCheck<'_>, limits: &Limits, target: &dyn Target) -> Result<Vec<Finding>, MatcherError> {
    let Some(versions) = history.written_versions() else {
        target.record_unread("the files commits wrote could not be listed".to_string());
        return Ok(Vec::new());
    };
    let blobs: Vec<String> = versions.iter().map(|version| version.blob.clone()).collect::<BTreeSet<_>>().into_iter().collect();
    let read = history.objects().read_blobs(&blobs, limits.largest_blob_bytes, limits.written_bytes);
    let unread = versions.iter().filter(|version| !read.contains_key(&version.blob)).count();
    if unread > 0 {
        target.record_history_note(HistoryNote::NotKnownClean(format!(
            "{unread} file version(s) that commits wrote could not be read in full, so they are not known to be clean."
        )));
    }
    let mut findings = Vec::new();
    for version in versions.iter().filter(|version| read.contains_key(&version.blob)) {
        let path = version.path.with_surrogates_replaced();
        let unread = || format!("commit {}: {path} could not be read", first_chars(&version.commit, 12));
        let before = match &version.before {
            Some(blob) => history.objects().blob_text(blob).ok_or_else(unread),
            None => Ok(String::new()),
        };
        let signature = match before.map(|before| check.payload_written(&path, &decoded_text(&read[&version.blob]), version.before.as_ref().map(|_| before.as_str()))) {
            Err(missed) => {
                target.record_unread(missed);
                continue;
            }
            Ok(judged) => judged,
        };
        let signature = match signature {
            Ok(Some(signature)) => signature,
            Ok(None) => continue,
            Err(HistoryError::Pattern(error)) => return Err(error.into()),
            Err(_) => {
                target.record_unread(unread());
                continue;
            }
        };
        let what = signature.get("shown_as").filter(|shown| shown.is_truthy()).map_or_else(|| signature.description(), |shown| shown.display_text());
        let mut finding = finding_of(&signature, &FilePath::new(version.path.clone()));
        finding.severity = Severity::Critical;
        finding.confidence = Confidence::Confirmed;
        finding.remediation = Remediation::Report;
        finding.vector = Some(COMMIT_PAYLOAD_VECTOR.to_string());
        finding.commit_sha = Some(version.commit.clone());
        finding.evidence = Some(format!("commit {} wrote a known payload its parent did not hold ({what})", first_chars(&version.commit, 10)).into());
        finding.payload_paths = vec![version.path.clone()];
        findings.push(finding);
    }
    Ok(findings)
}
