//! Git facts held in memory, for testing the investigation rules without git.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use saw_domains::investigate::analyse::git_facts::{BlobFile, CommitFacts, GitFacts, WrittenAgainstParent};
use saw_domains::investigate::analyse::push_log::{LoggedActor, LoggedPush};

/// A repository in memory: each commit's parents, tree blobs and diffs, and its refs.
#[derive(Default)]
pub struct MemoryRepository {
    pub parents: BTreeMap<String, Vec<String>>,
    pub trees: BTreeMap<String, BTreeSet<String>>,
    pub diffs: Vec<WrittenAgainstParent>,
    pub refs: Vec<(String, String)>,
    /// The commits no question about gets an answer, as when git cannot read their objects.
    pub unanswered: BTreeSet<String>,
    pub faults: RefCell<Vec<String>>,
}

/// Give a 40-character id from a short name.
pub fn id(name: &str) -> String {
    format!("{name:0<40}")
}

impl MemoryRepository {
    /// Add a commit with its parents, its tree's blobs and what it writes against each parent.
    pub fn commit(&mut self, name: &str, parents: &[&str], tree: &[&str], written: &[&[(&str, &str)]]) {
        self.parents.insert(id(name), parents.iter().map(|parent| id(parent)).collect());
        self.trees.insert(id(name), tree.iter().map(|blob| id(blob)).collect());
        for against in written {
            let written = against.iter().map(|(blob, path)| (id(blob), path.to_string())).collect();
            self.diffs.push(WrittenAgainstParent { commit: id(name), written });
        }
    }

    /// Point a ref at a commit.
    pub fn named(&mut self, reference: &str, commit: &str) {
        self.refs.push((reference.to_string(), id(commit)));
        self.refs.sort();
    }

    /// Make every question about a commit go unanswered.
    pub fn unreadable(&mut self, commit: &str) {
        self.unanswered.insert(id(commit));
    }

    fn answered(&self, commits: &[&str]) -> bool {
        let unanswered = commits.iter().any(|commit| self.unanswered.contains(*commit));
        if unanswered {
            self.faults.borrow_mut().push("a question went unanswered".into());
        }
        !unanswered
    }

    fn reached(&self, commit: &str) -> BTreeSet<String> {
        let mut seen = BTreeSet::new();
        let mut waiting = vec![commit.to_string()];
        while let Some(next) = waiting.pop() {
            if self.parents.contains_key(&next) && seen.insert(next.clone()) {
                waiting.extend(self.parents[&next].iter().cloned());
            }
        }
        seen
    }
}

impl GitFacts for MemoryRepository {
    fn refs(&self) -> Vec<(String, String)> {
        self.refs.clone()
    }

    fn refs_containing(&self, commits: &[String]) -> BTreeSet<String> {
        self.refs.iter().filter(|(_, tip)| commits.iter().any(|commit| self.reached(tip).contains(commit))).map(|(name, _)| name.clone()).collect()
    }

    fn brought(&self, after: &str, before: Option<&str>) -> BTreeSet<String> {
        if !self.answered(&[after, before.unwrap_or_default()]) {
            return BTreeSet::new();
        }
        let had = before.map(|before| self.reached(before)).unwrap_or_default();
        self.reached(after).difference(&had).cloned().collect()
    }

    fn tree_blobs(&self, commit: &str) -> BTreeSet<String> {
        if !self.answered(&[commit]) {
            return BTreeSet::new();
        }
        self.trees.get(commit).cloned().unwrap_or_default()
    }

    fn existing_commits(&self, ids: &[String]) -> BTreeSet<String> {
        ids.iter().filter(|asked| self.parents.contains_key(*asked)).cloned().collect()
    }

    fn written_against_parents(&self) -> Vec<WrittenAgainstParent> {
        self.diffs.clone()
    }

    fn commit(&self, asked: &str) -> Option<CommitFacts> {
        let parents = self.parents.get(asked)?.clone();
        Some(CommitFacts { parents, author: "someone".into(), author_time: "2020-01-01T00:00:00+00:00".into(), committer_time: "2020-01-01T00:00:00+00:00".into() })
    }

    fn blob_file(&self, blob: &str) -> Option<BlobFile> {
        Some(BlobFile { bytes: 10, sha256: format!("sha256-of-{}", &blob[..4]) })
    }

    fn faults(&self) -> Vec<String> {
        self.faults.borrow().clone()
    }
}

/// Give a logged push of a kind by an actor at a time, from one commit to another.
pub fn push(kind: &str, actor: &str, time: &str, before: Option<&str>, after: Option<&str>) -> LoggedPush {
    LoggedPush {
        before: Some(before.map_or_else(|| "0".repeat(40), id)),
        after: Some(after.map_or_else(|| "0".repeat(40), id)),
        reference: Some("refs/heads/main".into()),
        timestamp: time.into(),
        activity_type: kind.into(),
        actor: Some(LoggedActor { login: Some(actor.into()) }),
    }
}
