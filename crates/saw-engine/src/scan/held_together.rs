//! The stored versions a commit holds side by side, for a file whose finding depends on the file beside it.

use std::collections::BTreeSet;
use std::path::Path;

use saw_detect::matchers::FilePath;
use saw_detect::signatures::Signatures;
use saw_detect::tool_names::{file_is_named, in_the_same_folder};
use saw_git::history::GitRepo;
use saw_git::history::deliveries::entries_at;
use saw_git::history::reads::{Entry, SYMLINK_MODE};
use saw_git::pushed::Introduced;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::invocation::folder_of;

use super::{LocalRun, ScanSession};
use crate::examiner::matchers::MatcherSet;
use crate::policy::Policy;

/// The versions commits hold side by side, and the paths git could not answer about.
#[derive(Debug, Clone, Default)]
pub struct HeldTogether {
    /// Each version with the one beside it.
    pub pairs: Vec<[Introduced; 2]>,
    pub unread: BTreeSet<SurrogateText>,
}

impl ScanSession {
    /// Pair each version whose finding depends on a file beside it with every version of that file one of the commits holds with it.
    pub fn held_together(&self, policy: &Policy, repo: &Path, versions: &[Introduced], listed: &BTreeSet<SurrogateText>, commits: &[String]) -> HeldTogether {
        self.local_run(policy, false).held_together(repo, versions, listed, commits)
    }

    /// Name the files the matchers read to judge a file, and each listed one of such a name in other letter case.
    pub fn read_beside(&self, policy: &Policy, path: &SurrogateText, listed: &BTreeSet<SurrogateText>) -> BTreeSet<SurrogateText> {
        self.local_run(policy, false).files_beside(path, listed)
    }
}

impl LocalRun<'_> {
    /// Pair each version whose finding depends on a file beside it with every version of that file one of the commits holds with it.
    pub fn held_together(&self, repo: &Path, versions: &[Introduced], listed: &BTreeSet<SurrogateText>, commits: &[String]) -> HeldTogether {
        held_together(&GitRepo::new(repo, self.git, None), |path| self.files_beside(path, listed), versions, commits)
    }

    /// Tell whether a file's finding depends on a file beside it.
    pub fn is_judged_beside(&self, path: &SurrogateText) -> bool {
        !self.files_beside(path, &BTreeSet::new()).is_empty()
    }

    pub(super) fn files_beside(&self, path: &SurrogateText, listed: &BTreeSet<SurrogateText>) -> BTreeSet<SurrogateText> {
        files_beside(self.signatures, self.matchers, path, listed)
    }
}

/// Name the files the matchers read to judge a file, and each listed one of such a name in other letter case.
pub(super) fn files_beside(signatures: &Signatures, matchers: &MatcherSet, path: &SurrogateText, listed: &BTreeSet<SurrogateText>) -> BTreeSet<SurrogateText> {
    let file = FilePath::new(path.clone());
    let mut found: BTreeSet<SurrogateText> = BTreeSet::new();
    for beside in signatures.groups().iter().filter_map(|(name, _)| matchers.get(name)?.reads_beside(&file)) {
        let name = beside.shown().rsplit('/').next().unwrap_or_default();
        let is_read = |other: &str| in_the_same_folder(other, beside.shown()) && file_is_named(other, name);
        found.extend(listed.iter().filter(|other| is_read(FilePath::new((*other).clone()).shown())).cloned());
        found.insert(beside.exact().clone());
    }
    found
}

/// Pair each version with every version of each file `beside` names that one of the commits holds with it.
pub(super) fn held_together(objects: &GitRepo<'_>, beside: impl Fn(&SurrogateText) -> BTreeSet<SurrogateText>, versions: &[Introduced], commits: &[String]) -> HeldTogether {
    let mut held = HeldTogether::default();
    let mut paired: BTreeSet<&SurrogateText> = BTreeSet::new();
    for version in versions.iter().filter(|version| paired.insert(&version.path)) {
        for other in beside(&version.path) {
            pair(objects, (&version.path, &other), versions, commits, &mut held);
        }
    }
    held
}

/// Pair the versions of two paths in each commit that holds both.
fn pair(objects: &GitRepo<'_>, (path, beside): (&SurrogateText, &SurrogateText), versions: &[Introduced], commits: &[String], held: &mut HeldTogether) {
    let Some(held_at) = objects.held_at(commits, &[path.clone(), beside.clone(), folder_of(path.view()), folder_of(beside.view())]) else {
        held.unread.insert(path.clone());
        return;
    };
    let (mut asked, mut met) = (BTreeSet::new(), BTreeSet::new());
    for (commit, here) in commits.iter().zip(held_at) {
        let [Some(own), Some(other), ..] = here.as_slice() else { continue };
        let Some(version) = versions.iter().find(|version| version.path == *path && version.oid == *own && !version.link) else { continue };
        let (own, other) = (own.clone(), other.clone());
        if met.contains(&(own.clone(), other.clone())) || !asked.insert(here) {
            continue;
        }
        let Some(entries) = entries_at(objects, commit, Some(&[path.clone(), beside.clone()])) else {
            held.unread.insert(path.clone());
            continue;
        };
        if entries.len() == 2 && entries.iter().all(|(_, entry)| is_file(entry)) {
            met.insert((own, other.clone()));
            held.pairs.push([version.clone(), Introduced { path: beside.clone(), oid: other, link: false, executable: false, commit: commit.clone(), role: version.role }]);
        }
    }
}

fn is_file(entry: &Entry) -> bool {
    entry.is_blob() && entry.mode != SYMLINK_MODE
}
