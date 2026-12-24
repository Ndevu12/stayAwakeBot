//! The stored versions a commit holds side by side, for a file whose finding depends on the file beside it.

use std::collections::BTreeSet;
use std::path::Path;

use saw_detect::matchers::FilePath;
use saw_detect::tool_names::{file_is_named, in_the_same_folder};
use saw_git::history::GitRepo;
use saw_git::history::deliveries::entries_at;
use saw_git::history::reads::{Entry, SYMLINK_MODE};
use saw_git::pushed::Introduced;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{LocalRun, ScanSession};
use crate::policy::Policy;

/// The versions commits hold side by side, and the paths git could not answer about.
#[derive(Debug, Clone, Default)]
pub struct HeldTogether {
    /// Each version with the one beside it.
    pub pairs: Vec<[Introduced; 2]>,
    pub unread: BTreeSet<SurrogateText>,
}

impl ScanSession {
    /// Pair each version whose finding depends on a file beside it with every version of that file a listed commit holds with it.
    pub fn held_together(&self, policy: &Policy, repo: &Path, versions: &[Introduced], listed: &[Introduced]) -> HeldTogether {
        let run = self.local_run(policy, false);
        let mut held = HeldTogether::default();
        let mut paired: BTreeSet<&SurrogateText> = BTreeSet::new();
        for version in versions.iter().filter(|version| paired.insert(&version.path)) {
            for beside in run.files_beside(&version.path, listed) {
                run.pair(repo, (&version.path, &beside), versions, listed, &mut held);
            }
        }
        held
    }
}

impl LocalRun<'_> {
    /// Name the files the matchers read to judge a file, and each listed one of such a name in other letter case.
    fn files_beside(&self, path: &SurrogateText, listed: &[Introduced]) -> BTreeSet<SurrogateText> {
        let file = FilePath::new(path.clone());
        let mut found: BTreeSet<SurrogateText> = BTreeSet::new();
        for beside in self.signatures.groups().iter().filter_map(|(name, _)| self.matchers.get(name)?.reads_beside(&file)) {
            let name = beside.shown().rsplit('/').next().unwrap_or_default();
            let is_read = |other: &str| in_the_same_folder(other, beside.shown()) && file_is_named(other, name);
            found.extend(listed.iter().map(|version| &version.path).filter(|other| is_read(FilePath::new((*other).clone()).shown())).cloned());
            found.insert(beside.exact().clone());
        }
        found
    }

    /// Pair the versions of two paths in each listed commit that brought either.
    fn pair(&self, repo: &Path, (path, beside): (&SurrogateText, &SurrogateText), versions: &[Introduced], listed: &[Introduced], held: &mut HeldTogether) {
        let objects = GitRepo::new(repo, self.git, None);
        let (mut asked, mut met) = (BTreeSet::new(), BTreeSet::new());
        for commit in listed.iter().filter(|version| version.path == *path || version.path == *beside).map(|version| &version.commit) {
            if commit.is_empty() || !asked.insert(commit) {
                continue;
            }
            let Some(entries) = entries_at(&objects, commit, Some(&[path.clone(), beside.clone()])) else {
                held.unread.insert(path.clone());
                continue;
            };
            let blob_at = |wanted: &SurrogateText| entries.iter().find(|(at, entry)| at == wanted && is_file(entry)).map(|(_, entry)| entry.oid.clone());
            let (Some(own), Some(other)) = (blob_at(path), blob_at(beside)) else { continue };
            let Some(own) = versions.iter().find(|version| version.path == *path && version.oid == own && !version.link) else { continue };
            if met.insert((own.oid.clone(), other.clone())) {
                held.pairs.push([own.clone(), Introduced { path: beside.clone(), oid: other, link: false, executable: false, commit: commit.clone(), role: own.role }]);
            }
        }
    }
}

fn is_file(entry: &Entry) -> bool {
    entry.is_blob() && entry.mode != SYMLINK_MODE
}
