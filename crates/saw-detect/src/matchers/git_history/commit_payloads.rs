//! Finds each commit that is not a merge that wrote a known payload its parent's version of the file did not hold.

use std::collections::{BTreeSet, HashMap, HashSet};

use saw_git::history::reads::{HistoryReads, WrittenVersion};
use saw_git::merge::{HistoryError, Limits, first_chars};
use saw_model::finding::{Confidence, Finding, Remediation, Severity};
use saw_utils::program_text::decoded_text;

use super::HistoryNote;
use super::payload_check::{MergePayloadCheck, PathScope};
use crate::matchers::{FilePath, MatcherError, Target, finding_of};

/// How a commit's finding for a payload it wrote is told apart from a merge's.
pub const COMMIT_PAYLOAD_VECTOR: &str = "commit-payload";

/// What the read of the versions commits wrote leaves on a scan, in the order it was left.
#[derive(Debug, Clone)]
pub enum Recorded {
    Unread(String),
    Note(HistoryNote),
}

/// What the read of the versions commits wrote found: each finding, its refs named, and what it left on the scan.
#[derive(Debug, Clone, Default)]
pub struct CommitPayloads {
    pub findings: Vec<Finding>,
    pub recorded: Vec<Recorded>,
}

impl CommitPayloads {
    /// Leave on a scan what the read left.
    pub fn record_on(&self, target: &dyn Target) {
        for recorded in &self.recorded {
            match recorded {
                Recorded::Unread(why) => target.record_unread(why.clone()),
                Recorded::Note(note) => target.record_history_note(note.clone()),
            }
        }
    }
}

/// Build a finding for each file version a commit wrote that holds a known payload its parent's version did not.
pub fn commit_payload_findings(history: &dyn HistoryReads, versions: &[WrittenVersion], check: &MergePayloadCheck<'_>, limits: &Limits) -> Result<CommitPayloads, MatcherError> {
    let mut recorded = Vec::new();
    let (scopes, scope_of_version) = scopes_of(check, versions);
    let mut scopes_of_blob: HashMap<&str, BTreeSet<usize>> = HashMap::new();
    for (version, scope) in versions.iter().zip(&scope_of_version) {
        let held = scopes_of_blob.entry(version.blob.as_str()).or_default();
        held.extend(*scope);
    }
    let blobs: Vec<String> = scopes_of_blob.keys().map(|blob| blob.to_string()).collect();
    let mut may_hold: HashSet<(String, usize)> = HashSet::new();
    let mut texts: HashMap<String, String> = HashMap::new();
    let read = history.objects().visit_blobs(&blobs, limits.largest_blob_bytes, limits.written_bytes, &mut |blob, body| {
        let Some(held) = scopes_of_blob.get(blob).filter(|held| !held.is_empty()) else { return };
        let text = decoded_text(body);
        let matched: Vec<usize> = held.iter().copied().filter(|scope| check.may_hold_payload(&scopes[*scope], &text)).collect();
        if !matched.is_empty() {
            may_hold.extend(matched.into_iter().map(|scope| (blob.to_string(), scope)));
            texts.insert(blob.to_string(), text);
        }
    });
    let unread = versions.iter().filter(|version| !read.contains(&version.blob)).count();
    if unread > 0 {
        recorded.push(Recorded::Note(HistoryNote::NotKnownClean(format!(
            "{unread} file version(s) that commits wrote could not be read in full, so they are not known to be clean."
        ))));
    }
    let judged: Vec<&WrittenVersion> = versions
        .iter()
        .zip(&scope_of_version)
        .filter(|(version, scope)| scope.is_some_and(|scope| may_hold.contains(&(version.blob.clone(), scope))))
        .map(|(version, _)| version)
        .collect();
    let parents: Vec<String> = judged.iter().filter_map(|version| version.before.clone()).collect::<BTreeSet<_>>().into_iter().collect();
    let parent_bodies = if parents.is_empty() { Default::default() } else { history.objects().read_blobs(&parents, u64::MAX, u64::MAX) };
    let mut findings = Vec::new();
    for version in judged {
        let path = version.path.with_surrogates_replaced();
        let unread = || format!("commit {}: {path} could not be read", first_chars(&version.commit, 12));
        let before = match &version.before {
            Some(blob) => parent_bodies.get(blob).map(|body| decoded_text(body)).ok_or_else(unread),
            None => Ok(String::new()),
        };
        let signature = match before.map(|before| check.payload_written(&path, &texts[&version.blob], version.before.as_ref().map(|_| before.as_str()))) {
            Err(missed) => {
                recorded.push(Recorded::Unread(missed));
                continue;
            }
            Ok(judged) => judged,
        };
        let signature = match signature {
            Ok(Some(signature)) => signature,
            Ok(None) => continue,
            Err(HistoryError::Pattern(error)) => return Err(error.into()),
            Err(_) => {
                recorded.push(Recorded::Unread(unread()));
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
        finding.refs = history.refs_containing(&version.commit).unwrap_or_default();
        findings.push(finding);
    }
    Ok(CommitPayloads { findings, recorded })
}

/// Name the scope each version's path holds it to, each scope listed once: None for a path in a folder the scan leaves out.
fn scopes_of(check: &MergePayloadCheck<'_>, versions: &[WrittenVersion]) -> (Vec<PathScope>, Vec<Option<usize>>) {
    let mut scopes: Vec<PathScope> = Vec::new();
    let mut scope_ids: HashMap<PathScope, usize> = HashMap::new();
    let mut by_path: HashMap<String, Option<usize>> = HashMap::new();
    let of_version = versions
        .iter()
        .map(|version| {
            let path = version.path.with_surrogates_replaced();
            if let Some(known) = by_path.get(&path) {
                return *known;
            }
            let id = check.scope_of(&path).map(|scope| {
                *scope_ids.entry(scope.clone()).or_insert_with(|| {
                    scopes.push(scope);
                    scopes.len() - 1
                })
            });
            by_path.insert(path, id);
            id
        })
        .collect();
    (scopes, of_version)
}
