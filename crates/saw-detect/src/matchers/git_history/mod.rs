//! The evil-merge detector: matches merge commits that brought in content beyond a clean merge of
//! their parents, where no review of either parent shows it.

mod commit_payloads;
mod findings;
mod payload_check;

pub use commit_payloads::COMMIT_PAYLOAD_VECTOR;

pub use findings::unchecked_note;
pub use payload_check::MergePayloadCheck;

pub use saw_git::merge::Limits;

use std::sync::{Arc, Mutex};

use saw_git::history::reads::WrittenVersion;
use commit_payloads::CommitPayloads;

/// One read of the versions commits wrote: the repository's object store, the versions, the folders left out and what the read found.
type CommitPayloadsRead = (String, Vec<WrittenVersion>, Vec<String>, CommitPayloads);

use saw_git::history::reads::{HistoryReads, ReplayError};
use saw_utils::encodings::surrogate_text::SurrogateStr;

use saw_git::merge::{HistoryError, JudgedResolutions, LOADER_REASON_PREFIX, MergeChecks, PayloadCheck, ReadBudget, first_chars, merge_evidence};
use crate::matchers::base::build_confirmed_loader_check;
use crate::matchers::content::Corroborators;
use crate::matchers::{MatchedFinding, Matcher, MatcherError, Target};
use crate::obfuscation::{AnalyzeDelta, is_generated_context};
use crate::signatures::Signature;

/// What the matcher reads of a scanned folder's history.
pub struct HistoryView<'a> {
    /// The reads of the repository's history.
    pub history: &'a dyn HistoryReads,
    /// The merges to check, None for every merge on the repository's branches, tags and fetched
    /// branches.
    pub merge_scope: Option<Vec<String>>,
    /// The folders the scan leaves out, by name.
    pub exclude_dirs: Vec<String>,
}

/// A note the matcher leaves on the scan beside its findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryNote {
    /// Merges past the most the scan checks, which leave the history not called clean.
    MergesLeftUnchecked(String),
    /// A merge whose files could not all be read for a known payload.
    NotKnownClean(String),
    /// The warning main prints when no repository can be made to replay merges in, after which
    /// each merge is read against its first parent.
    ReplayUnavailable(String),
}

/// The matcher of evil merges.
pub struct GitHistoryMatcher {
    analyze: AnalyzeDelta,
    corroborators: Corroborators,
    all_signatures: Vec<Signature>,
    limits: Limits,
    commit_payloads_read: Mutex<Vec<CommitPayloadsRead>>,
    resolutions_judged: Mutex<Vec<(String, Arc<JudgedResolutions>)>>,
}

impl GitHistoryMatcher {
    /// Build the matcher. Takes the analysis of a merge-introduced hunk, the corroborators the
    /// payload check holds fingerprints to, every signature of the database and the limits on what
    /// it checks and reads. Returns the matcher.
    pub fn new(analyze: AnalyzeDelta, corroborators: Corroborators, all_signatures: Vec<Signature>, limits: Limits) -> GitHistoryMatcher {
        GitHistoryMatcher { analyze, corroborators, all_signatures, limits, commit_payloads_read: Mutex::default(), resolutions_judged: Mutex::default() }
    }

    /// Name the obfuscation in a merge-introduced hunk, none in vendored, minified or generated
    /// paths. Takes the path, the hunk and the file before it. Returns the reason or None, or why
    /// the path pattern stopped.
    fn obfuscation_reason(&self, path: &str, delta: &str, baseline: &str) -> Result<Option<String>, saw_utils::patterns::PatternError> {
        if is_generated_context(path)? {
            return Ok(None);
        }
        (self.analyze)(delta, baseline)
    }

    /// Read the versions commits wrote for known payloads, once for each object store, history and set of left-out folders the scan asks about again.
    fn commit_payloads_of(&self, history: &dyn HistoryReads, store: Option<String>, versions: Vec<WrittenVersion>, check: &MergePayloadCheck<'_>, left_out: &[String]) -> Result<CommitPayloads, MatcherError> {
        let Some(store) = store else {
            return commit_payloads::commit_payload_findings(history, &versions, check, &self.limits);
        };
        let mut read = self.commit_payloads_read.lock().expect("the reads are never poisoned");
        if let Some((_, _, _, known)) = read.iter().find(|(held_in, known, folders, _)| *held_in == store && *known == versions && folders == left_out) {
            return Ok(known.clone());
        }
        let found = commit_payloads::commit_payload_findings(history, &versions, check, &self.limits)?;
        read.push((store, versions, left_out.to_vec(), found.clone()));
        Ok(found)
    }

    /// Give the conflict resolutions judged in an object store, none yet for a store first seen.
    fn resolutions_judged_in(&self, store: &str) -> Arc<JudgedResolutions> {
        let mut judged = self.resolutions_judged.lock().expect("the judgements are never poisoned");
        if let Some((_, known)) = judged.iter().find(|(held_in, _)| held_in == store) {
            return Arc::clone(known);
        }
        let made = Arc::new(JudgedResolutions::default());
        judged.push((store.to_string(), Arc::clone(&made)));
        made
    }
}

/// Keep the evil-merge signatures by id, the first position and the last entry of each id. Takes
/// the signatures. Returns them.
fn evil_merge_signatures(signatures: &[Signature]) -> Vec<(String, &Signature)> {
    let mut kept: Vec<(String, &Signature)> = Vec::new();
    for signature in signatures.iter().filter(|signature| signature.text("kind") == Some("evil-merge")) {
        let id = signature.id();
        match kept.iter_mut().find(|(known, _)| *known == id) {
            Some(entry) => entry.1 = signature,
            None => kept.push((id, signature)),
        }
    }
    kept
}

impl Matcher for GitHistoryMatcher {
    fn handles(&self) -> &'static str {
        "git-history"
    }

    fn partitionable(&self) -> bool {
        false
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let graded = evil_merge_signatures(signatures);
        if graded.is_empty() {
            return Ok(Vec::new());
        }
        let Some(view) = target.git_history() else { return Ok(Vec::new()) };
        if view.merge_scope.as_ref().is_some_and(Vec::is_empty) || (view.merge_scope.is_none() && !view.history.is_git_repo()) {
            return Ok(Vec::new());
        }
        let confidence = |signature: &Signature| signature.text("confidence").map(String::from);
        let reported = |signature: &Signature| signature.text("remediation") == Some("report");
        let loader = graded.iter().map(|(_, signature)| *signature).find(|signature| confidence(signature).as_deref() != Some("heuristic") && !reported(signature));
        let heuristic = graded.iter().map(|(_, signature)| *signature).find(|signature| confidence(signature).as_deref() == Some("heuristic"));
        let payload_merge = graded.iter().map(|(_, signature)| *signature).find(|signature| confidence(signature).as_deref() == Some("confirmed") && reported(signature));
        let every = if self.all_signatures.is_empty() { signatures } else { &self.all_signatures };
        let loader_check = build_confirmed_loader_check(every)?;
        let payload_check = match payload_merge {
            Some(_) => Some(MergePayloadCheck::new(every, &view.exclude_dirs, &self.corroborators)?),
            None => None,
        };
        let loader_hit = |hunk: &str| loader_check.check(SurrogateStr::Text(hunk), &self.corroborators);
        let obfuscation = |path: &str, delta: &str, baseline: &str| self.obfuscation_reason(path, delta, baseline);
        let history = view.history;
        let store = history.object_store();
        let judged = store.as_deref().map(|store| self.resolutions_judged_in(store));
        let checks = MergeChecks {
            loader: &loader_hit,
            obfuscation: &obfuscation,
            payload: payload_check.as_ref().map(|check| check as &dyn PayloadCheck<Payload = Signature>),
            limits: &self.limits,
            judged: judged.as_deref(),
        };
        let budget = ReadBudget::new(&self.limits);
        let unreplayed = |warning: String| target.record_history_note(HistoryNote::ReplayUnavailable(warning));
        let replay = match history.replay() {
            Ok(replay) => Some(replay),
            Err(ReplayError::Unavailable(warning)) => {
                unreplayed(warning);
                None
            }
            Err(ReplayError::Failed(why)) => return Err(MatcherError::Unscannable(why)),
        };
        let merges = match &view.merge_scope {
            Some(named) => named.clone(),
            None => match history.merge_commits() {
                Some(merges) => merges,
                None => {
                    target.record_unread("the merge commits could not be listed".to_string());
                    return Ok(Vec::new());
                }
            },
        };
        let most = self.limits.most_merges_checked;
        if merges.len() > most {
            target.record_history_note(HistoryNote::MergesLeftUnchecked(format!("{} of {} merge commits were not checked", merges.len() - most, merges.len())));
        }
        let mut findings = Vec::new();
        for merge in merges.iter().take(most) {
            let read = match merge_evidence(history, merge, replay.as_deref(), &checks, &budget, &unreplayed) {
                Ok(read) => read,
                Err(HistoryError::Unread(missed)) => {
                    target.record_unread(format!("merge {}: {} could not be read", first_chars(merge, 12), missed.0));
                    continue;
                }
                Err(HistoryError::Pattern(error)) => return Err(error.into()),
                Err(HistoryError::ReplayFailed(why)) => return Err(MatcherError::Unscannable(why)),
            };
            if !read.unread.is_empty() {
                target.record_history_note(HistoryNote::NotKnownClean(unchecked_note(merge, &read.unread)));
            }
            let loads = read.flagged.values().any(|reason| reason.starts_with(LOADER_REASON_PREFIX));
            let finding = if loads || (read.payloads.is_empty() && !read.flagged.is_empty()) {
                let Some(finding) = findings::added_finding(history, merge, &read, loader, heuristic) else {
                    return Err(MatcherError::Ungradable(format!("no evil-merge signature grades merge {merge}")));
                };
                finding
            } else if let (false, Some(signature)) = (read.payloads.is_empty(), payload_merge) {
                findings::payload_finding(history, merge, &read, signature)
            } else if let (false, Some(signature)) = (read.unread.is_empty(), heuristic) {
                findings::unchecked_finding(history, merge, &read.unread, signature)
            } else {
                continue;
            };
            findings.push(finding);
        }
        let mut commit_findings = Vec::new();
        if let (Some(check), None) = (&payload_check, &view.merge_scope) {
            match history.written_versions() {
                Some(versions) => {
                    let found = self.commit_payloads_of(history, store, versions, check, &view.exclude_dirs)?;
                    found.record_on(target);
                    commit_findings = found.findings;
                }
                None => target.record_unread("the files commits wrote could not be listed".to_string()),
            }
        }
        let collisions_from = findings.len();
        if let (Some(replay), Some(signature)) = (&replay, signatures.iter().find(|signature| signature.text("kind") == Some("collision-attack-object"))) {
            findings.extend(replay.collision_attacks().iter().map(|oid| findings::collision_attack_finding(signature, oid)));
        }
        drop(replay);
        for finding in &mut findings {
            let Some(commit) = finding.commit_sha.clone() else { continue };
            finding.refs = history.refs_containing(&commit).unwrap_or_default();
        }
        findings.splice(collisions_from..collisions_from, commit_findings);
        Ok(findings.into_iter().map(|finding| MatchedFinding { finding, matched_text: None }).collect())
    }
}
