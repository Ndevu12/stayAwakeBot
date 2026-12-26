//! Reads the files of a target whose place on disk answers to more than one name git tracks.

use std::collections::{BTreeSet, HashMap, HashSet};

use saw_model::finding::{Confidence, Finding};
use saw_utils::encodings::surrogate_text::SurrogateText;

use saw_detect::matchers::FilePath;
use saw_detect::signatures::Signatures;
use saw_platform::files::path_of_text;

use super::{LocalScan, Reading};
use super::unknown_bareness::with_the_files_on_disk;
use crate::examiner::examine::examine;
use crate::examiner::local::{HeldInGit, LocalTarget};
use crate::judge::Evidence;
use crate::planner::PlannedTarget;

/// The check of a folder's links.
const LINKS: &str = "symlink";
/// The checks that read several files of a project together.
const READ_FILES_TOGETHER: [&str; 2] = ["dependency-audit", "task-package-script"];

impl LocalScan<'_> {
    /// Add what git's own version holds for each file that shares its place with another and lies there with other content, telling each
    /// finding once, and mark the findings no text on the disk gives.
    pub(super) fn with_shared_places<'t>(&'t self, evidence: Evidence, target: &LocalTarget<'t>, planned: &PlannedTarget, display: &SurrogateText, chosen: &Signatures) -> Evidence {
        let (held, mut evidence) = (target.held_in_git(), evidence);
        let one_at_a_time = chosen.only(|name| self.matchers.get(name).is_some_and(|matcher| matcher.partitionable()));
        let read_together = chosen.only(|name| READ_FILES_TOGETHER.contains(&name));
        if let (Some(tree), false) = (held.tree(), held.behind_the_disk().is_empty()) {
            let behind: BTreeSet<SurrogateText> = held.behind_the_disk().iter().map(|name| name.exact().clone()).collect();
            let narrowed = PlannedTarget { include_only: Some(behind.iter().filter_map(path_of_text).collect()), ..planned.clone() };
            let each_alone = self.target_of(&narrowed, display, Reading::OnDisk).reading_the_stored_tree(tree.clone());
            let together = self.target_of(planned, display, Reading::OnDisk).reading_git_before_disk(target);
            for mut in_git in [examine(&each_alone, self.matchers, &one_at_a_time), examine(&together, self.matchers, &read_together)] {
                in_git.by_matcher.values_mut().flatten().for_each(|finding| finding.only_in_git = behind.contains(&finding.path));
                evidence = with_the_files_on_disk(without_less_sure_ones(evidence, &in_git), in_git);
            }
        }
        told_once(&mut evidence, &[held.respelled(), held.told_by_the_disk()].concat());
        mark_the_ones_in_git_alone(&mut evidence, held);
        let named_by_the_disk: BTreeSet<SurrogateText> = confirmed_under_other_names(&evidence, held);
        if !named_by_the_disk.is_empty() {
            let narrowed = PlannedTarget { include_only: Some(named_by_the_disk.iter().filter_map(path_of_text).collect()), ..planned.clone() };
            let as_shown = |planned: &PlannedTarget| self.target_of(planned, display, Reading::OnDisk).as_the_disk_shows_it();
            mark_the_ones_git_confirms(&mut evidence, &named_by_the_disk, &examine(&as_shown(&narrowed), self.matchers, &one_at_a_time));
            mark_the_ones_git_confirms(&mut evidence, &named_by_the_disk, &examine(&as_shown(planned), self.matchers, &read_together));
        }
        evidence
    }
}

/// Name each file with a confirmed finding whose own name has its place on disk, none in a target where every file has.
fn confirmed_under_other_names(evidence: &Evidence, held: &HeldInGit<'_>) -> BTreeSet<SurrogateText> {
    let hidden: HashSet<&SurrogateText> = held.names().iter().map(FilePath::exact).collect();
    if hidden.is_empty() && held.behind_the_disk().is_empty() {
        return BTreeSet::new();
    }
    let confirmed = evidence.by_matcher.values().flatten().filter(|finding| finding.confidence == Confidence::Confirmed && !finding.only_in_git);
    confirmed.map(|finding| &finding.path).filter(|path| !hidden.contains(path)).cloned().collect()
}

/// Mark each confirmed finding of these files that a reading of the disk alone does not confirm. Checks that reading left out are passed over.
fn mark_the_ones_git_confirms(evidence: &mut Evidence, files: &BTreeSet<SurrogateText>, on_disk: &Evidence) {
    for (matcher, found) in &mut evidence.by_matcher {
        let Some(shown) = on_disk.by_matcher.get(matcher) else { continue };
        let confirmed: HashSet<_> = shown.iter().filter(|finding| finding.confidence == Confidence::Confirmed).map(|finding| (&finding.path, &finding.signature_id)).collect();
        for finding in found.iter_mut().filter(|finding| finding.confidence == Confidence::Confirmed && files.contains(&finding.path)) {
            finding.only_in_git |= !confirmed.contains(&(&finding.path, &finding.signature_id));
        }
    }
}

/// Mark each finding of a link or a file whose place on disk another one has, but for a file whose text the disk has too and tells under
/// no other name.
fn mark_the_ones_in_git_alone(evidence: &mut Evidence, held: &HeldInGit<'_>) {
    let hidden: HashSet<&SurrogateText> = held.names().iter().map(FilePath::exact).collect();
    let links: HashSet<&SurrogateText> = held.links().map(FilePath::exact).collect();
    let on_disk_too: HashMap<&SurrogateText, &SurrogateText> = held.on_disk_too().iter().map(|(name, listed)| (name.exact(), listed.exact())).collect();
    if hidden.is_empty() && links.is_empty() {
        return;
    }
    for (matcher, found) in &mut evidence.by_matcher {
        let told: HashSet<_> = found.iter().map(|finding| (finding.path.clone(), finding.signature_id.clone(), finding.line, finding.confidence)).collect();
        for finding in found {
            let told_as = |listed: &SurrogateText| told.contains(&(listed.clone(), finding.signature_id.clone(), finding.line, finding.confidence));
            let hidden_here = hidden.contains(&finding.path) && on_disk_too.get(&finding.path).is_none_or(|listed| told_as(listed));
            finding.only_in_git |= hidden_here || matcher == LINKS && links.contains(&finding.path);
        }
    }
}

/// Leave out each finding that is not confirmed where another reading confirms the same one.
pub(super) fn without_less_sure_ones(mut evidence: Evidence, other: &Evidence) -> Evidence {
    for (name, found) in &mut evidence.by_matcher {
        let surer = |one: &Finding| other.by_matcher.get(name).is_some_and(|others| others.iter().any(|other| other.confidence == Confidence::Confirmed && other.signature_id == one.signature_id && other.path == one.path));
        found.retain(|finding| finding.confidence == Confidence::Confirmed || !surer(finding));
    }
    evidence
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
