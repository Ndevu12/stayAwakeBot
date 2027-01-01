//! Sorts a repository's carrying refs the way the reports name them: branches and tags whose tip or
//! history holds a payload, pull request refs, and overwritten commits GitHub still serves.

use saw_model::documents::investigation::RepositoryInvestigation;
use saw_model::documents::investigation_rules::RefKind;

use super::words::short_id;

/// A repository's carrying refs by what the clean-up does with them.
#[derive(Debug, Default)]
pub struct RefGroups<'a> {
    pub branches_now: Vec<&'a str>,
    pub branches_past: Vec<&'a str>,
    pub tags_now: Vec<&'a str>,
    pub tags_past: Vec<&'a str>,
    pub pull_refs: Vec<&'a str>,
    /// The ids of the overwritten commits pinned at collection.
    pub overwritten: Vec<&'a str>,
    pub others: Vec<&'a str>,
    /// The names the copy held outside `refs/`, such as `HEAD`.
    pub outside_refs: Vec<&'a str>,
}

impl RefGroups<'_> {
    /// Give the branches and tags whose tip holds it, a tag written as `tags/<name>`.
    pub fn tips_now(&self) -> Vec<String> {
        self.branches_now.iter().map(|name| name.to_string()).chain(self.tags_now.iter().map(|name| format!("tags/{name}"))).collect()
    }

    /// Give the branches and tags whose history alone holds it, a tag written as `tags/<name>`.
    pub fn tips_past(&self) -> Vec<String> {
        self.branches_past.iter().map(|name| name.to_string()).chain(self.tags_past.iter().map(|name| format!("tags/{name}"))).collect()
    }
}

/// Give the commits whose cached views GitHub Support purges, each once: the carrying commits, then
/// the overwritten commits GitHub still serves, by short id.
pub fn commits_to_purge(repository: &RepositoryInvestigation) -> Vec<String> {
    let groups = ref_groups(repository);
    let mut seen = std::collections::BTreeSet::new();
    let every = repository.carrying_commits.iter().map(|commit| commit.commit.as_str()).chain(groups.overwritten.iter().copied());
    every.filter(|commit| seen.insert(*commit)).map(short_id).collect()
}

/// Give a repository's carrying refs sorted into groups.
pub fn ref_groups(repository: &RepositoryInvestigation) -> RefGroups<'_> {
    let mut groups = RefGroups::default();
    for state in &repository.refs {
        let (at_tip, name) = (!state.tip_blobs.is_empty(), state.short_name());
        match (state.kind(), at_tip) {
            (RefKind::Branch, true) => groups.branches_now.push(name),
            (RefKind::Branch, false) if state.history_carries => groups.branches_past.push(name),
            (RefKind::Tag, true) => groups.tags_now.push(name),
            (RefKind::Tag, false) if state.history_carries => groups.tags_past.push(name),
            (RefKind::PullRequest, _) => groups.pull_refs.push(&state.reference),
            (RefKind::Overwritten, _) => groups.overwritten.push(name),
            (RefKind::Other, _) => groups.others.push(&state.reference),
            (RefKind::OutsideRefs, _) => groups.outside_refs.push(name),
            _ => {}
        }
    }
    groups
}
