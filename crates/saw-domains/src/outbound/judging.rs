//! Reads what a push sends in main's order: its new work and what its refs will serve, then the
//! history it carries, then, for a short while, what an earlier check left.

use std::collections::{BTreeSet, HashSet};
use std::time::{Duration, Instant};

use saw_detect::tool_names::READ_BY_TOOLS;
use saw_engine::ledger::push_record::PushRecord;
use saw_engine::scan::{LocalRun, PushedVersion, batches};
use saw_git::Git;
use saw_git::pushed::{CommitWithParents, Introduced, MOST_VERSIONS_LISTED, PushScope, PushUpdate, Role, history_entries, introduced};
use saw_model::finding::Confidence;
use saw_platform::deadline::{Deadline, finished_before_deadline};
use saw_utils::data_value::Value;
use std::path::Path;

use super::progress::{Key, Progress, Unlisted, key_of};

const EARLIER_CHECK: Duration = Duration::from_secs(3);
const HISTORY_CHUNK: usize = 2_000;

/// What reading a push needs: the scan run, git, the repository's git folder, the record and the deadline.
pub(super) struct Reader<'r> {
    pub run: &'r LocalRun<'r>,
    pub git: &'r Git,
    pub git_dir: &'r Path,
    pub record: &'r PushRecord,
    pub deadline: Deadline,
    pub seen: HashSet<Key>,
    pub fresh: HashSet<Key>,
    /// The pairs of versions judged together.
    pub judged_pairs: HashSet<[Key; 2]>,
    /// Each version confirmed, with what it was confirmed for.
    pub confirmed_versions: HashSet<(Key, String)>,
}

impl Reader<'_> {
    /// Read the push and what an earlier check left, writing what it establishes into the progress.
    pub fn read(&mut self, progress: &mut Progress, updates: &[PushUpdate], remote: Option<&str>) {
        let Some(scope) = finished_before_deadline(|| introduced(self.git, None, self.git_dir, updates, remote, READ_BY_TOOLS, MOST_VERSIONS_LISTED)).flatten() else { return };
        let unnamed: Vec<Introduced> = scope.unnamed.iter().map(|oid| Introduced { path: oid.as_str().into(), oid: oid.clone(), link: false, commit: String::new(), role: Role::NewWork, executable: false }).collect();
        let by_role = |role: Role| scope.entries.iter().filter(move |entry| entry.role == role).cloned();
        let ordered: Vec<Introduced> = by_role(Role::NewWork).chain(unnamed.iter().cloned()).chain(by_role(Role::Served)).collect();
        let first = self.unseen(ordered);
        let named = self.judged_with_another(&scope.entries);
        let served = scope.entries.iter().filter(|entry| entry.role == Role::Served && named.contains(&entry.path) && !entry.commit.is_empty()).map(|entry| &entry.commit);
        let tips = served.chain(&scope.trees).collect::<BTreeSet<_>>().into_iter().map(|tip| (tip.clone(), Vec::new(), Role::Served));
        let commits: Vec<Unlisted> = scope.work.iter().map(|(commit, parents)| (commit.clone(), parents.clone(), Role::NewWork)).chain(tips).collect();
        progress.unlisted_earlier = self.record.unlisted.iter().filter_map(unlisted_commit).collect();
        progress.earlier = self.record.pending.iter().filter_map(pending_version).filter(|entry| !self.record.is_verified(&entry.path, &entry.oid.as_str().into())).collect();
        progress.unlisted_now = scope.history.iter().map(|(commit, parents)| (commit.clone(), parents.clone(), scope.history_role)).collect();
        progress.queue = first.clone();
        self.fresh = by_role(Role::NewWork).chain(unnamed.iter().cloned()).map(|entry| key_of(&entry)).collect();
        let (merges, history_merges) = (scope.merges.clone(), scope.history_merges.clone());
        progress.scope = Some(scope);
        let is_scanned = self.scan_all(progress, first, &merges, None);
        if !self.read_brought_together(progress, &named, commits, None) || !is_scanned || !self.read_history(progress, &history_merges, true, None) {
            return;
        }
        progress.push_read = true;
        progress.unlisted_earlier.retain(|(commit, _, _)| !progress.listed.contains(commit));
        let until = Instant::now() + EARLIER_CHECK;
        let named = self.judged_with_another(&progress.earlier);
        let commits = progress.earlier.iter().filter(|entry| named.contains(&entry.path) && !entry.commit.is_empty()).map(|entry| (entry.commit.clone(), Vec::new(), entry.role)).collect();
        let earlier = self.unseen(progress.earlier.clone());
        if self.scan_all(progress, earlier, &[], Some(until)) && self.read_brought_together(progress, &named, commits, Some(until)) {
            self.read_history(progress, &[], false, Some(until));
        }
    }

    fn unseen(&mut self, entries: Vec<Introduced>) -> Vec<Introduced> {
        entries.into_iter().filter(|entry| !self.record.is_verified(&entry.path, &entry.oid.as_str().into()) && self.seen.insert(key_of(entry))).collect()
    }

    fn read_history(&mut self, progress: &mut Progress, merges: &[String], now: bool, until: Option<Instant>) -> bool {
        let mut first = true;
        loop {
            let Some(role) = waiting(progress, now).first().map(|(_, _, role)| *role) else { return true };
            if self.stopped(progress) || until.is_some_and(|until| Instant::now() > until) {
                return !progress.stop && !now;
            }
            let chunk: Vec<CommitWithParents> = waiting(progress, now).iter().take(HISTORY_CHUNK).take_while(|(_, _, kind)| *kind == role).map(|(commit, parents, _)| (commit.clone(), parents.clone())).collect();
            let listed = finished_before_deadline(|| history_entries(self.git, None, self.git_dir, &chunk, role, READ_BY_TOOLS, MOST_VERSIONS_LISTED)).flatten();
            let scope = progress.scope.get_or_insert_with(PushScope::default);
            let Some(listed) = listed else {
                scope.complete = scope.complete && !now;
                return false;
            };
            if self.stopped(progress) {
                return false;
            }
            let named = self.judged_with_another(&listed.entries);
            let later = self.unseen(listed.entries);
            let scope = progress.scope.get_or_insert_with(PushScope::default);
            scope.submodules += listed.submodules;
            scope.links_not_held.extend(listed.links_not_held);
            scope.complete = scope.complete && listed.complete;
            progress.from_history.extend(later.iter().map(key_of));
            progress.listed.extend(chunk.iter().map(|(commit, _)| commit.clone()));
            if now {
                progress.queue.extend(later.iter().cloned());
                progress.unlisted_now.drain(..chunk.len());
            } else {
                progress.earlier.extend(later.iter().cloned());
                let rest = progress.unlisted_earlier.split_off(chunk.len());
                progress.unlisted_earlier = rest.into_iter().filter(|(commit, _, _)| !progress.listed.contains(commit)).collect();
            }
            let is_scanned = self.scan_all(progress, later, if first { merges } else { &[] }, until);
            let commits = chunk.into_iter().map(|(commit, parents)| (commit, parents, role)).collect();
            if !self.read_brought_together(progress, &named, commits, until) || !is_scanned {
                return false;
            }
            first = false;
        }
    }

    fn scan_all(&mut self, progress: &mut Progress, entries: Vec<Introduced>, merges: &[String], until: Option<Instant>) -> bool {
        let (beside_another, alone): (Vec<Introduced>, Vec<Introduced>) = entries.into_iter().partition(|entry| self.run.is_judged_beside(&entry.path));
        let mut split = batches(&alone);
        split.extend(batches(&beside_another));
        if split.is_empty() && !merges.is_empty() {
            split.push(Vec::new());
        }
        for (index, batch) in split.iter().enumerate() {
            if self.stopped(progress) {
                return false;
            }
            if until.is_some_and(|until| Instant::now() > until) {
                return true;
            }
            if !self.scan_batch(progress, batch, if index == 0 { merges } else { &[] }) {
                return false;
            }
        }
        true
    }

    fn scan_batch(&mut self, progress: &mut Progress, batch: &[Introduced], merges: &[String]) -> bool {
        let versions: Vec<PushedVersion> = batch.iter().map(PushedVersion::of).collect();
        let Some(scanned) = finished_before_deadline(|| self.run.pushed_batch(self.git_dir, &versions, merges)) else {
            progress.stop = true;
            return false;
        };
        let mut confirmed_paths: HashSet<String> = HashSet::new();
        for (finding, place) in scanned.findings {
            let entry = place.map(|place| &batch[place]);
            let commit = entry.map_or_else(|| finding.commit_sha.clone().unwrap_or_default(), |entry| entry.commit.clone());
            let role = entry.map_or(Role::NewWork, |entry| entry.role);
            if finding.confidence == Confidence::Confirmed {
                confirmed_paths.insert(finding.shown_path().into_owned());
                self.confirmed_versions.extend(entry.map(|entry| (key_of(entry), finding.signature_id.clone())));
                progress.confirmed.push((finding, commit, role));
            } else if entry.is_none_or(|entry| self.fresh.contains(&key_of(entry))) {
                progress.suspicious.push(finding.path.clone());
            }
        }
        progress.outside_git += scanned.outside_git.len();
        for (entry, version) in batch.iter().zip(&versions) {
            let key = key_of(entry);
            let unread = scanned.unread.contains(&version.path);
            progress.done.insert(key.clone());
            if unread {
                progress.unread.insert(key);
            } else if !confirmed_paths.contains(&version.path) {
                progress.verified.push(key);
            }
        }
        true
    }

    pub(super) fn stopped(&self, progress: &mut Progress) -> bool {
        if self.deadline.passed() {
            progress.stop = true;
        }
        progress.stop
    }
}

fn waiting(progress: &Progress, now: bool) -> &[Unlisted] {
    if now { &progress.unlisted_now } else { &progress.unlisted_earlier }
}

fn unlisted_commit(entry: &Value) -> Option<(String, Vec<String>, Role)> {
    let parents = entry.get("parents")?.as_list()?.iter().filter_map(|parent| parent.as_text_replacing_surrogates()).collect();
    Some((entry.get("commit")?.as_text_replacing_surrogates()?, parents, Role::earlier(&entry.get("role")?.as_text_replacing_surrogates()?)))
}

fn pending_version(entry: &Value) -> Option<Introduced> {
    let role = entry.get("role").and_then(|role| role.as_text_replacing_surrogates()).unwrap_or_else(|| Role::NewWork.as_text().to_string());
    Some(Introduced {
        path: entry.get("path")?.to_surrogate_text()?,
        oid: entry.get("oid")?.as_text_replacing_surrogates()?,
        link: entry.get("link").is_some_and(|link| link.is_truthy()),
        commit: entry.get("commit")?.as_text_replacing_surrogates()?,
        role: Role::earlier(&role),
        executable: false,
    })
}
