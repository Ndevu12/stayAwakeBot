//! Judges the files that are a payload only together, in each commit of a push that brings them together.

use std::collections::BTreeSet;
use std::time::Instant;

use saw_engine::scan::{CommitInRole, PushedVersion};
use saw_git::pushed::Introduced;
use saw_model::finding::Confidence;
use saw_platform::deadline::finished_before_deadline;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::judging::Reader;
use super::progress::{Progress, key_of};

impl Reader<'_> {
    /// Name the files among some versions that saw judges with another one.
    pub(super) fn judged_with_another(&self, entries: &[Introduced]) -> BTreeSet<SurrogateText> {
        let paths: BTreeSet<&SurrogateText> = entries.iter().map(|entry| &entry.path).collect();
        paths.into_iter().filter(|path| self.run.is_judged_with_another(path)).cloned().collect()
    }

    /// Judge each pair of files the commits bring together, given the named ones, and keep each commit left to judge for a later check.
    /// Tells whether the check has time to read on.
    pub(super) fn read_brought_together(&mut self, progress: &mut Progress, named: &BTreeSet<SurrogateText>, commits: Vec<CommitInRole>, until: Option<Instant>) -> bool {
        if named.is_empty() || commits.is_empty() {
            return !progress.stop;
        }
        let answered = if self.stopped(progress) { None } else { finished_before_deadline(|| self.run.brought_together(self.git_dir, named, &commits)) };
        progress.stop |= answered.is_none();
        let Some(brought) = answered.flatten() else {
            progress.unjudged.extend(commits);
            return !progress.stop;
        };
        let trees = progress.scope.as_ref().map(|scope| scope.trees.clone()).unwrap_or_default();
        let mut left: BTreeSet<String> = BTreeSet::new();
        for pair in brought {
            let keys = [key_of(&pair[0]), key_of(&pair[1])];
            if self.judged_pairs.contains(&keys) {
                continue;
            }
            let is_late = until.is_some_and(|until| Instant::now() > until) || self.stopped(progress);
            let versions = [PushedVersion::of(&pair[0]), PushedVersion::of(&pair[1])];
            let scanned = if is_late { None } else { finished_before_deadline(|| self.run.pushed_batch(self.git_dir, &versions, &[])) };
            let [judged, _] = pair;
            let Some(scanned) = scanned else {
                self.stopped(progress);
                left.insert(judged.commit);
                continue;
            };
            let mut is_confirmed = false;
            for (finding, _) in scanned.findings.into_iter().filter(|(finding, place)| *place == Some(0) && finding.confidence == Confidence::Confirmed) {
                is_confirmed = true;
                if self.confirmed_versions.insert((keys[0].clone(), finding.signature_id.clone())) {
                    let commit = if trees.contains(&judged.commit) { String::new() } else { judged.commit.clone() };
                    progress.confirmed.push((finding, commit, judged.role));
                }
            }
            if !is_confirmed && versions.iter().any(|version| scanned.unread.contains(&version.path)) {
                left.insert(judged.commit);
            } else {
                self.judged_pairs.insert(keys);
            }
        }
        progress.unjudged.extend(commits.into_iter().filter(|(commit, _, _)| left.contains(commit)));
        !progress.stop
    }
}
