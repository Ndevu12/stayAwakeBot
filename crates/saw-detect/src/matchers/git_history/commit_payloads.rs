//! Finds each commit that is not a merge that wrote a known payload its parent's version of the file did not hold, each version's verdict taken from the judgement of the stored versions.

use std::collections::BTreeMap;

use saw_git::history::reads::{HistoryReads, WrittenVersion};
use saw_git::merge::first_chars;
use saw_model::finding::{Confidence, Finding, Remediation, Severity};

use super::HistoryNote;
use super::payload_check::PayloadSignatures;
use crate::matchers::{FilePath, finding_of};

/// How a commit's finding for a payload it wrote is told apart from a merge's.
pub const COMMIT_PAYLOAD_VECTOR: &str = "commit-payload";

/// What the judgement of one stored version of a file says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionVerdict {
    /// The version was read: the severity and confidence its confirmed findings give each signature they name, by id.
    Read(BTreeMap<String, (Severity, Confidence)>),
    /// The version could not be read in full.
    Unread,
}

/// The judgement of each stored version, by the path it was written at and its blob.
pub trait VersionVerdicts {
    /// Give the verdict on the version a blob holds at a path.
    fn verdict(&self, path: &str, blob: &str) -> VersionVerdict;
}

/// What the attribution leaves on a scan, in the order it was left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recorded {
    Unread(String),
    Note(HistoryNote),
}

/// What the attribution found: each finding, its refs named, and what it left on the scan.
#[derive(Debug, Clone, Default)]
pub struct CommitPayloads {
    pub findings: Vec<Finding>,
    pub recorded: Vec<Recorded>,
}

/// Build a finding for each file version a commit wrote whose verdict names a payload signature the verdict on its parent's version does not.
pub fn commit_payload_findings(history: &dyn HistoryReads, versions: &[WrittenVersion], held_to: &PayloadSignatures<'_>, verdicts: &dyn VersionVerdicts) -> CommitPayloads {
    let mut findings = Vec::new();
    let mut unread_parents = Vec::new();
    let mut unread = 0;
    for version in versions {
        let path = version.path.with_surrogates_replaced();
        let Some(signatures) = held_to.at(&path) else { continue };
        let VersionVerdict::Read(written) = verdicts.verdict(&path, &version.blob) else {
            unread += 1;
            continue;
        };
        let carried: Vec<_> = signatures.into_iter().filter(|signature| written.contains_key(&signature.id())).collect();
        if carried.is_empty() {
            continue;
        }
        let before = match version.before.as_deref().map(|blob| verdicts.verdict(&path, blob)) {
            None => BTreeMap::new(),
            Some(VersionVerdict::Read(held)) => held,
            Some(VersionVerdict::Unread) => {
                unread_parents.push(Recorded::Unread(format!("commit {}: {path} could not be read", first_chars(&version.commit, 12))));
                continue;
            }
        };
        let Some(signature) = carried.into_iter().find(|signature| !before.contains_key(&signature.id())) else { continue };
        let what = signature.get("shown_as").filter(|shown| shown.is_truthy()).map_or_else(|| signature.description(), |shown| shown.display_text());
        let mut finding = finding_of(signature, &FilePath::new(version.path.clone()));
        (finding.severity, finding.confidence) = written[&signature.id()].clone();
        finding.remediation = Remediation::Report;
        finding.vector = Some(COMMIT_PAYLOAD_VECTOR.to_string());
        finding.commit_sha = Some(version.commit.clone());
        finding.evidence = Some(format!("commit {} wrote a known payload its parent did not hold ({what})", first_chars(&version.commit, 10)).into());
        finding.payload_paths = vec![version.path.clone()];
        finding.refs = history.refs_containing(&version.commit).unwrap_or_default();
        findings.push(finding);
    }
    let mut recorded = Vec::new();
    if unread > 0 {
        recorded.push(Recorded::Note(HistoryNote::NotKnownClean(format!(
            "{unread} file version(s) that commits wrote could not be read in full, so they are not known to be clean."
        ))));
    }
    recorded.extend(unread_parents);
    CommitPayloads { findings, recorded }
}
