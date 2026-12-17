//! Names the commits that wrote a known payload, each written version's verdict taken from the one
//! judgement of the stored versions.

use std::collections::{BTreeMap, HashMap};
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
use crate::judge::{Judgement, Later, judge_later};
use saw_utils::data_value::Value;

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
        self.scan.deadline.stop_if_passed();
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
    /// Find the commits that wrote a known payload, adding each to `found`.
    pub(super) fn commit_payloads<'s>(&self, target: &LocalTarget<'_>, chosen: &Signatures, root: &Path, stored_rounds: &dyn Fn() -> Option<&'s StoredRounds>, found: &mut CommitPayloads) {
        if self.matchers.get(HISTORY_MATCHER).is_none() || payload_merge_signature(chosen.for_matcher(HISTORY_MATCHER)).is_none() {
            return;
        }
        let Some(view) = target.git_history().filter(|view| view.merge_scope.is_none()) else { return };
        let every = self.signatures.every_signature();
        let held_to = match PayloadSignatures::new(every.iter().copied(), &view.exclude_dirs) {
            Ok(held_to) => held_to,
            Err(error) => return found.recorded.push(Recorded::Unread(format!("the payload signatures could not be read: {error}"))),
        };
        let Some(versions) = view.history.written_versions() else { return found.recorded.push(Recorded::Unread("the files commits wrote could not be listed".to_string())) };
        let Some(stored) = stored_rounds() else { return commit_payload_findings(view.history, &versions, &held_to, &Unjudged, found) };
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
        commit_payload_findings(view.history, &versions, &held_to, &verdicts, found);
    }
}

/// No verdict, for a scan that asks no git.
struct Unjudged;

impl VersionVerdicts for Unjudged {
    fn verdict(&self, _path: &str, _blob: &str) -> VersionVerdict {
        VersionVerdict::Unread
    }
}

/// Add what the commits' check found to a judgement already made, and name what it could not read.
pub(super) fn add_to(judged: &mut Judgement, found: CommitPayloads, chosen: &Signatures, allowlist: &[Value]) -> Vec<String> {
    let mut later = Later { findings: found.findings, ..Later::default() };
    for recorded in found.recorded {
        match recorded {
            Recorded::Unread(why) => later.read_errors.push(why),
            Recorded::Note(HistoryNote::NotKnownClean(note) | HistoryNote::MergesLeftUnchecked(note) | HistoryNote::ReplayUnavailable(note)) => later.notes.push(note),
        }
    }
    let unread = later.read_errors.clone();
    judge_later(judged, later, allowlist, &chosen.every_signature());
    unread
}
