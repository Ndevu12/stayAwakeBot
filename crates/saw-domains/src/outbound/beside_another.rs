//! Reads each pushed version whose finding depends on a file beside it with every version of that file a
//! commit of the push holds with it, before the version counts as read.

use std::collections::{BTreeSet, HashSet};

use saw_engine::scan::PushedVersion;
use saw_git::pushed::Introduced;
use saw_model::finding::Confidence;
use saw_platform::deadline::finished_before_deadline;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::judging::Reader;
use super::progress::{Key, Progress, key_of};

impl Reader<'_> {
    /// Judge the held-back versions beside what the commits of `entries` hold with them, then mark each read,
    /// and clean when no pair confirmed it.
    pub(super) fn read_beside_another(&mut self, progress: &mut Progress, entries: &[Introduced], held_back: Vec<Introduced>) -> bool {
        if held_back.is_empty() {
            return true;
        }
        if self.deadline.passed() {
            progress.stop = true;
            return false;
        }
        let listed: BTreeSet<SurrogateText> = entries.iter().map(|entry| entry.path.clone()).collect();
        let commits: Vec<String> = entries.iter().map(|entry| entry.commit.clone()).filter(|commit| !commit.is_empty()).collect::<BTreeSet<_>>().into_iter().collect();
        let Some(held) = finished_before_deadline(|| self.run.held_together(self.git_dir, &held_back, &listed, &commits)) else {
            progress.stop = true;
            return false;
        };
        let mut unread: HashSet<Key> = held_back.iter().filter(|entry| held.unread.contains(&entry.path)).map(key_of).collect();
        let mut confirmed: HashSet<(Key, String)> = HashSet::new();
        for pair in &held.pairs {
            let versions = [PushedVersion::of(&pair[0]), PushedVersion::of(&pair[1])];
            let Some(scanned) = finished_before_deadline(|| self.run.pushed_batch(self.git_dir, &versions, &[])) else {
                progress.stop = true;
                return false;
            };
            let key = key_of(&pair[0]);
            if scanned.unread.contains(&versions[0].path) {
                unread.insert(key.clone());
            }
            for (finding, place) in scanned.findings {
                if place == Some(0) && finding.confidence == Confidence::Confirmed && confirmed.insert((key.clone(), finding.signature_id.clone())) {
                    progress.confirmed.push((finding, pair[0].commit.clone(), pair[0].role));
                }
            }
        }
        for entry in held_back {
            let key = key_of(&entry);
            progress.done.insert(key.clone());
            if unread.contains(&key) {
                progress.unread.insert(key);
            } else if !confirmed.iter().any(|(found, _)| *found == key) {
                progress.verified.push(key);
            }
        }
        true
    }
}
