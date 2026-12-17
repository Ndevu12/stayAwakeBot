//! Names the commits that wrote a known payload, each written version's verdict taken from the one
//! judgement of the stored versions.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use saw_detect::matchers::Target;
use saw_detect::matchers::git_history::{
    CommitPayloads, HistoryNote, PayloadSignatures, Recorded, VersionVerdict, VersionVerdicts, commit_payload_findings, payload_merge_signature,
};
use saw_detect::signatures::Signatures;
use saw_model::finding::Confidence;

use super::LocalScan;
use super::history::StoredRounds;
use crate::examiner::local::LocalTarget;
use crate::judge::Evidence;

/// The matcher whose findings the commits' findings are listed with.
const HISTORY_MATCHER: &str = "git-history";

/// The verdicts of the judged rounds: the history's stored versions, then the written versions it does not list.
struct RoundVerdicts<'s, 'a> {
    scan: &'s LocalScan<'a>,
    root: &'s Path,
    readings: [&'s StoredRounds; 2],
    place: HashMap<(String, String), (usize, usize)>,
}

impl VersionVerdicts for RoundVerdicts<'_, '_> {
    fn verdict(&self, path: &str, blob: &str) -> VersionVerdict {
        let Some((reading, index)) = self.place.get(&(path.to_string(), blob.to_string())) else { return VersionVerdict::Unread };
        let round = self.scan.judged_round(self.root, self.readings[*reading], *index);
        if round.read_errors.iter().any(|unread| unread == path) {
            return VersionVerdict::Unread;
        }
        let named = round.findings.iter().filter(|finding| finding.confidence == Confidence::Confirmed && finding.shown_path() == path);
        VersionVerdict::Read(named.map(|finding| (finding.signature_id.clone(), (finding.severity, finding.confidence.clone()))).collect())
    }
}

/// Find the reading and round each version is read in, by path and blob.
fn places(readings: &[&StoredRounds]) -> HashMap<(String, String), (usize, usize)> {
    let mut place = HashMap::new();
    for (reading, stored) in readings.iter().enumerate() {
        for (path, ids) in stored.versions() {
            for (index, id) in ids.iter().enumerate() {
                place.entry((path.clone(), id.clone())).or_insert((reading, index));
            }
        }
    }
    place
}

impl LocalScan<'_> {
    /// Find the commits that wrote a known payload, None when the scan does not check them.
    pub(super) fn commit_payloads<'s>(&self, target: &LocalTarget<'_>, chosen: &Signatures, root: &Path, is_repo: bool, stored_rounds: &dyn Fn() -> Option<&'s StoredRounds>) -> Option<CommitPayloads> {
        if !is_repo || self.matchers.get(HISTORY_MATCHER).is_none() {
            return None;
        }
        payload_merge_signature(chosen.for_matcher(HISTORY_MATCHER))?;
        let view = target.git_history().filter(|view| view.merge_scope.is_none())?;
        let every = self.signatures.every_signature();
        let held_to = match PayloadSignatures::new(every.iter().copied(), &view.exclude_dirs) {
            Ok(held_to) => held_to,
            Err(error) => return Some(unread(format!("the payload signatures could not be read: {error}"))),
        };
        let Some(versions) = view.history.written_versions() else { return Some(unread("the files commits wrote could not be listed".to_string())) };
        let Some(stored) = stored_rounds() else { return Some(commit_payload_findings(view.history, &versions, &held_to, &Unjudged)) };
        let listed = places(&[stored]);
        let mut missing: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for version in &versions {
            let path = version.path.with_surrogates_replaced();
            for blob in std::iter::once(&version.blob).chain(&version.before) {
                let ids = missing.entry(path.clone()).or_default();
                if !listed.contains_key(&(path.clone(), blob.clone())) && !ids.contains(blob) {
                    ids.push(blob.clone());
                }
            }
        }
        let beyond = StoredRounds::of_versions(missing.into_iter().filter(|(_, ids)| !ids.is_empty()).collect());
        let readings = [stored, &beyond];
        let verdicts = RoundVerdicts { scan: self, root, place: places(&readings), readings };
        Some(commit_payload_findings(view.history, &versions, &held_to, &verdicts))
    }
}

/// No verdict, for a scan that asks no git.
struct Unjudged;

impl VersionVerdicts for Unjudged {
    fn verdict(&self, _path: &str, _blob: &str) -> VersionVerdict {
        VersionVerdict::Unread
    }
}

fn unread(why: String) -> CommitPayloads {
    CommitPayloads { findings: Vec::new(), recorded: vec![Recorded::Unread(why)] }
}

/// Add what the commits' check found to the evidence: its findings with the history matcher's, ahead of the collision-attack findings, and what it could not read.
pub(super) fn add_to(evidence: &mut Evidence, found: CommitPayloads, chosen: &Signatures) {
    let collisions: BTreeSet<String> =
        chosen.for_matcher(HISTORY_MATCHER).iter().filter(|signature| signature.text("kind") == Some("collision-attack-object")).map(|signature| signature.id()).collect();
    let listed = evidence.by_matcher.entry(HISTORY_MATCHER.to_string()).or_default();
    let at = listed.iter().position(|finding| collisions.contains(&finding.signature_id)).unwrap_or(listed.len());
    listed.splice(at..at, found.findings);
    if !evidence.matcher_order.iter().any(|name| name == HISTORY_MATCHER) {
        evidence.matcher_order.push(HISTORY_MATCHER.to_string());
    }
    for recorded in found.recorded {
        match recorded {
            Recorded::Unread(why) => evidence.read_errors.push(why),
            Recorded::Note(HistoryNote::NotKnownClean(note)) => evidence.coverage_notes.push(note),
            Recorded::Note(HistoryNote::MergesLeftUnchecked(note)) => evidence.merges_left_unchecked.push(note),
            Recorded::Note(HistoryNote::ReplayUnavailable(warning)) => evidence.coverage_notes.push(warning),
        }
    }
}
