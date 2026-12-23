//! Reads the files of a target whose place on disk answers to more than one name git tracks.

use std::collections::{BTreeSet, HashSet};

use saw_model::finding::{Confidence, Finding};
use saw_utils::encodings::surrogate_text::SurrogateText;

use saw_detect::matchers::FilePath;
use saw_detect::signatures::Signatures;
use saw_platform::files::path_of_text;

use super::{LocalScan, Reading};
use super::unknown_bareness::with_the_files_on_disk;
use crate::examiner::examine::examine;
use crate::examiner::local::LocalTarget;
use crate::judge::Evidence;
use crate::planner::PlannedTarget;

/// The checks that read several files of a project together.
const READ_FILES_TOGETHER: [&str; 2] = ["dependency-audit", "task-package-script"];

impl LocalScan<'_> {
    /// Add what git's own version holds for each file that shares its place with another and lies there with other content, telling each
    /// finding once. Gives the files whose findings no file on the disk has under their name.
    pub(super) fn with_shared_places<'t>(&'t self, evidence: Evidence, target: &LocalTarget<'t>, planned: &PlannedTarget, display: &SurrogateText, chosen: &Signatures) -> (Evidence, Vec<SurrogateText>) {
        let (held, mut evidence, mut only_in_git) = (target.held_in_git(), evidence, Vec::new());
        if let (Some(tree), false) = (held.tree(), held.behind_the_disk().is_empty()) {
            let behind: BTreeSet<SurrogateText> = held.behind_the_disk().iter().map(|name| name.exact().clone()).collect();
            let narrowed = PlannedTarget { include_only: Some(behind.iter().filter_map(path_of_text).collect()), ..planned.clone() };
            let each_alone = self.target_of(&narrowed, display, Reading::OnDisk).reading_the_stored_tree(tree.clone());
            let together = self.target_of(planned, display, Reading::OnDisk).reading_git_before_disk(target);
            let one_at_a_time = chosen.only(|name| self.matchers.get(name).is_some_and(|matcher| matcher.partitionable()));
            let read_together = chosen.only(|name| READ_FILES_TOGETHER.contains(&name));
            let confirmed_on_disk = confirmed(&evidence);
            for in_git in [examine(&each_alone, self.matchers, &one_at_a_time), examine(&together, self.matchers, &read_together)] {
                evidence = with_the_files_on_disk(without_less_sure_ones(evidence, &in_git), in_git);
            }
            only_in_git = behind.difference(&confirmed_on_disk).cloned().collect();
        }
        told_once(&mut evidence, &[held.respelled(), held.told_by_the_disk()].concat());
        only_in_git.extend(names_the_disk_tells(&evidence, held.on_disk_too()));
        (evidence, only_in_git)
    }
}

/// Name each path with a confirmed finding.
fn confirmed(evidence: &Evidence) -> BTreeSet<SurrogateText> {
    evidence.by_matcher.values().flatten().filter(|finding| finding.confidence == Confidence::Confirmed).map(|finding| finding.path.clone()).collect()
}

/// Leave out each finding that is not confirmed where another reading confirms the same one.
fn without_less_sure_ones(mut evidence: Evidence, other: &Evidence) -> Evidence {
    for (name, found) in &mut evidence.by_matcher {
        let surer = |one: &Finding| other.by_matcher.get(name).is_some_and(|others| others.iter().any(|other| other.confidence == Confidence::Confirmed && other.signature_id == one.signature_id && other.path == one.path));
        found.retain(|finding| finding.confidence == Confidence::Confirmed || !surer(finding));
    }
    evidence
}

/// Name the files whose every finding the disk's own name for their place has too.
fn names_the_disk_tells(evidence: &Evidence, on_disk_too: &[(FilePath, FilePath)]) -> Vec<SurrogateText> {
    if on_disk_too.is_empty() {
        return Vec::new();
    }
    let told: HashSet<_> = evidence.by_matcher.values().flatten().map(|finding| (&finding.path, &finding.signature_id, finding.line, finding.confidence)).collect();
    let told_twice = |(name, listed): &&(FilePath, FilePath)| {
        let mut found = evidence.by_matcher.values().flatten().filter(|finding| finding.path == *name.exact());
        found.all(|finding| told.contains(&(listed.exact(), &finding.signature_id, finding.line, finding.confidence)))
    };
    on_disk_too.iter().filter(told_twice).map(|(name, _)| name.exact().clone()).collect()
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
