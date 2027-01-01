//! The facts the analysis rules read from one evidence repository, behind a trait the rules are
//! tested through without git.

use std::collections::{BTreeMap, BTreeSet};

pub use saw_git::evidence_repository::{NO_COMMIT, WrittenAgainstParent};

/// What one commit records about itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommitFacts {
    pub parents: Vec<String>,
    pub author: String,
    pub author_time: String,
    pub committer_time: String,
}

/// A stored blob's size and the sha256 of its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobFile {
    pub bytes: u64,
    pub sha256: String,
}

/// The git facts of one repository.
pub trait GitFacts {
    /// Give every ref with its tip, by name.
    fn refs(&self) -> Vec<(String, String)>;
    /// Give the names of the refs whose history holds any of the commits.
    fn refs_containing(&self, commits: &[String]) -> BTreeSet<String>;
    /// Give the commits `after` reaches that `before` does not.
    fn brought(&self, after: &str, before: Option<&str>) -> BTreeSet<String>;
    /// Give every blob a commit's tree holds.
    fn tree_blobs(&self, commit: &str) -> BTreeSet<String>;
    /// Give the ids that name a commit here.
    fn existing_commits(&self, ids: &[String]) -> BTreeSet<String>;
    /// Give every diff of every commit against each of its parents, in the order git lists them.
    fn written_against_parents(&self) -> Vec<WrittenAgainstParent>;
    /// Give what a commit records about itself.
    fn commit(&self, id: &str) -> Option<CommitFacts>;
    /// Give a stored blob's size and the sha256 of its content.
    fn blob_file(&self, blob: &str) -> Option<BlobFile>;
    /// Give each question these facts could not answer, in the order asked.
    fn faults(&self) -> Vec<String>;
}

/// Each commit's tree blobs among the carried ones, asked of git once per commit.
pub struct TipBlobs<'a> {
    facts: &'a dyn GitFacts,
    carried: &'a BTreeSet<String>,
    known: std::cell::RefCell<BTreeMap<String, BTreeSet<String>>>,
}

impl<'a> TipBlobs<'a> {
    /// Hold the facts and the blobs that count as carried.
    pub fn new(facts: &'a dyn GitFacts, carried: &'a BTreeSet<String>) -> TipBlobs<'a> {
        TipBlobs { facts, carried, known: std::cell::RefCell::default() }
    }

    /// Give the carried blobs a commit's tree holds.
    pub fn of(&self, commit: &str) -> BTreeSet<String> {
        if let Some(known) = self.known.borrow().get(commit) {
            return known.clone();
        }
        let held: BTreeSet<String> = self.facts.tree_blobs(commit).intersection(self.carried).cloned().collect();
        self.known.borrow_mut().insert(commit.to_string(), held.clone());
        held
    }
}

/// The facts of a repository with no commits, whose evidence holds no bundle.
pub struct NoRepository;

impl GitFacts for NoRepository {
    fn refs(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    fn refs_containing(&self, _commits: &[String]) -> BTreeSet<String> {
        BTreeSet::new()
    }

    fn brought(&self, _after: &str, _before: Option<&str>) -> BTreeSet<String> {
        BTreeSet::new()
    }

    fn tree_blobs(&self, _commit: &str) -> BTreeSet<String> {
        BTreeSet::new()
    }

    fn existing_commits(&self, _ids: &[String]) -> BTreeSet<String> {
        BTreeSet::new()
    }

    fn written_against_parents(&self) -> Vec<WrittenAgainstParent> {
        Vec::new()
    }

    fn commit(&self, _id: &str) -> Option<CommitFacts> {
        None
    }

    fn blob_file(&self, _blob: &str) -> Option<BlobFile> {
        None
    }

    fn faults(&self) -> Vec<String> {
        Vec::new()
    }
}
