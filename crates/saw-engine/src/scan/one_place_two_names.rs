//! Reads the files of a target whose place on disk answers to more than one name git tracks.

use std::collections::BTreeSet;

use saw_model::finding::Confidence;
use saw_utils::encodings::surrogate_text::SurrogateText;

use saw_detect::matchers::FilePath;
use saw_detect::signatures::Signatures;
use saw_platform::files::path_of_text;

use super::LocalScan;
use super::unknown_bareness::with_the_files_on_disk;
use crate::examiner::examine::examine;
use crate::examiner::local::LocalTarget;
use crate::examiner::stored_tree::StoredTree;
use crate::judge::Evidence;
use crate::planner::PlannedTarget;

impl LocalScan<'_> {
    /// Add what git's own version holds for each file that shares its place with another and lies there with other content, telling each
    /// finding once. Gives the files whose findings are in git's version alone.
    pub(super) fn with_shared_places(&self, evidence: Evidence, target: &LocalTarget<'_>, planned: &PlannedTarget, display: &SurrogateText, chosen: &Signatures) -> (Evidence, Vec<SurrogateText>) {
        let (held, mut evidence) = (target.held_in_git(), evidence);
        told_once(&mut evidence, held.respelled());
        let behind = held.behind_the_disk();
        let (Some(access), false) = (self.git, behind.is_empty()) else { return (evidence, Vec::new()) };
        let names = behind.iter().filter_map(|(name, _)| path_of_text(name.exact())).collect();
        let narrowed = PlannedTarget { include_only: Some(names), ..planned.clone() };
        let stored = StoredTree::of_files(&planned.root, access.git, access.pass, behind.to_vec(), self.options);
        let of_one_file = chosen.only(|name| self.matchers.get(name).is_some_and(|matcher| matcher.partitionable()));
        let in_git = examine(&self.target_of(&narrowed, display, super::Reading::OnDisk).reading_the_stored_tree(stored), self.matchers, &of_one_file);
        let confirmed_on_disk = paths(&evidence, |confidence| confidence == Confidence::Confirmed);
        let only_in_git = paths(&in_git, |_| true).difference(&confirmed_on_disk).cloned().collect();
        (with_the_files_on_disk(evidence, in_git), only_in_git)
    }
}

/// Name each path with a finding of this confidence.
fn paths(evidence: &Evidence, wanted: impl Fn(Confidence) -> bool) -> BTreeSet<SurrogateText> {
    evidence.by_matcher.values().flatten().filter(|finding| wanted(finding.confidence)).map(|finding| finding.path.clone()).collect()
}

/// Drop each finding under git's name for a file that the same check also gave under the name the disk lists.
fn told_once(evidence: &mut Evidence, respelled: &[(FilePath, FilePath)]) {
    if respelled.is_empty() {
        return;
    }
    for found in evidence.by_matcher.values_mut() {
        let told: Vec<_> = found.iter().map(|finding| (finding.path.clone(), finding.signature_id.clone(), finding.line)).collect();
        found.retain(|finding| {
            let listed = respelled.iter().find(|(name, _)| *name.exact() == finding.path).map(|(_, listed)| listed.exact().clone());
            !listed.is_some_and(|listed| told.contains(&(listed, finding.signature_id.clone(), finding.line)))
        });
    }
}
