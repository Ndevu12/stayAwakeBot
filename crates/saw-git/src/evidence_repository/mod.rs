//! Reads what an opened evidence repository holds with registered git calls, and keeps each call git
//! could not answer.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::Path;

use crate::calls::{
    CAT_FILE_BLOB, CAT_FILE_COMMIT, CAT_FILE_OBJECT_TYPES, FOR_EACH_REF_NAMES_AND_IDS_UNDER, FOR_EACH_REF_NAMES_CONTAINING_ANY, LOG_PATH_VERSIONS, LS_TREE_ALL,
    REV_LIST_PARENTS_BETWEEN,
};
use crate::{Call, Git, Request};

mod opening;

pub use opening::open_bundle;

/// The id git writes for no commit.
pub const NO_COMMIT: &str = "0000000000000000000000000000000000000000";

/// The blobs one listed diff of a commit writes, against one of its parents.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WrittenAgainstParent {
    pub commit: String,
    /// Each blob the diff writes with the path it writes it at.
    pub written: Vec<(String, String)>,
}

/// The ref folders an investigation reads.
const READ_REFS: [&str; 4] = ["refs/heads/", "refs/tags/", "refs/pull/", "refs/recovered/"];

/// The most commits one `--contains` question names.
const CONTAINS_PER_CALL: usize = 200;

/// The most commits a listing of written versions walks.
const MOST_COMMITS_LISTED: &str = "100000000";

/// An opened evidence repository and the calls git could not answer in it.
pub struct EvidenceRepository<'a> {
    git: &'a Git,
    repo: &'a Path,
    faults: RefCell<Vec<String>>,
}

impl<'a> EvidenceRepository<'a> {
    /// Hold the git and the opened repository.
    pub fn new(git: &'a Git, repo: &'a Path) -> EvidenceRepository<'a> {
        EvidenceRepository { git, repo, faults: RefCell::default() }
    }

    /// Give each call git could not answer.
    pub fn faults(&self) -> Vec<String> {
        self.faults.borrow().clone()
    }

    fn output(&self, call: Call, fed: Option<String>) -> Vec<u8> {
        let shown = call.shown();
        let mut request = Request::new(Some(self.repo), call);
        request.stdin = fed.map(String::into_bytes);
        self.git.output(&request).unwrap_or_else(|error| {
            self.faults.borrow_mut().push(format!("git {shown} gave no answer: {error:?}"));
            Vec::new()
        })
    }

    fn text(&self, call: Call, fed: Option<String>) -> String {
        String::from_utf8_lossy(&self.output(call, fed)).into_owned()
    }

    /// Give each ref under heads, pull and recovered with its tip, by name.
    pub fn refs(&self) -> Vec<(String, String)> {
        let listed = self.text(FOR_EACH_REF_NAMES_AND_IDS_UNDER.with(&["refs/"]), None);
        let mut refs: Vec<(String, String)> = listed
            .lines()
            .filter_map(|line| line.split_once(' '))
            .filter(|(name, _)| READ_REFS.iter().any(|folder| name.starts_with(folder)))
            .map(|(name, id)| (name.to_string(), id.to_string()))
            .collect();
        refs.sort();
        refs
    }

    /// Give the names of the refs whose history holds any of the commits.
    pub fn refs_containing(&self, commits: &[String]) -> BTreeSet<String> {
        let mut named = BTreeSet::new();
        for chunk in commits.chunks(CONTAINS_PER_CALL) {
            let ids: Vec<&str> = chunk.iter().map(String::as_str).collect();
            named.extend(self.text(FOR_EACH_REF_NAMES_CONTAINING_ANY.with(&ids), None).lines().map(String::from));
        }
        named
    }

    /// Give the commits `after` reaches that `before` does not.
    pub fn brought(&self, after: &str, before: Option<&str>) -> BTreeSet<String> {
        let fed = before.map_or_else(|| format!("{after}\n"), |before| format!("{after}\n^{before}\n"));
        let listed = self.text(REV_LIST_PARENTS_BETWEEN.call(), Some(fed));
        listed.lines().filter_map(|line| line.split(' ').next()).filter(|id| !id.is_empty()).map(String::from).collect()
    }

    /// Give every blob a commit's tree holds.
    pub fn tree_blobs(&self, commit: &str) -> BTreeSet<String> {
        let listed = self.output(LS_TREE_ALL.with(&[commit]), None);
        let entries = listed.split(|byte| *byte == 0).filter_map(|entry| std::str::from_utf8(entry.split(|byte| *byte == b'\t').next()?).ok());
        entries.filter_map(|head| match head.split(' ').collect::<Vec<_>>()[..] { [_, "blob", id] => Some(id.to_string()), _ => None }).collect()
    }

    /// Give the ids that name a commit here.
    pub fn existing_commits(&self, ids: &[String]) -> BTreeSet<String> {
        let asked: BTreeSet<&String> = ids.iter().filter(|id| !id.is_empty() && id.as_str() != NO_COMMIT).collect();
        if asked.is_empty() {
            return BTreeSet::new();
        }
        let fed: String = asked.iter().map(|id| format!("{id}\n")).collect();
        let listed = self.text(CAT_FILE_OBJECT_TYPES.call(), Some(fed));
        listed.lines().filter_map(|line| line.strip_suffix(" commit")).map(String::from).collect()
    }

    /// Give every diff of every commit against each of its parents, in the order git lists them.
    pub fn written_against_parents(&self) -> Vec<WrittenAgainstParent> {
        let listed = self.output(LOG_PATH_VERSIONS.with(&[MOST_COMMITS_LISTED]), Some(String::new()));
        diffs_of(&listed)
    }

    /// Give a commit's raw object.
    pub fn commit_object(&self, id: &str) -> Vec<u8> {
        self.output(CAT_FILE_COMMIT.with(&[id]), None)
    }

    /// Give a stored blob's content, None when git does not hold it.
    pub fn blob_content(&self, blob: &str) -> Option<Vec<u8>> {
        self.git.output(&Request::new(Some(self.repo), CAT_FILE_BLOB.with(&[blob]))).ok()
    }
}

/// Read a raw `-z` listing of commits and their diffs into one entry per diff.
fn diffs_of(listed: &[u8]) -> Vec<WrittenAgainstParent> {
    let mut diffs: Vec<WrittenAgainstParent> = Vec::new();
    let mut fields = listed.split(|byte| *byte == 0);
    while let Some(field) = fields.next() {
        let field = field.strip_prefix(b"\n").unwrap_or(field);
        let Some(raw) = field.strip_prefix(b":") else {
            if !field.is_empty() {
                diffs.push(WrittenAgainstParent { commit: String::from_utf8_lossy(field).into_owned(), written: Vec::new() });
            }
            continue;
        };
        let path = String::from_utf8_lossy(fields.next().unwrap_or_default()).into_owned();
        let words: Vec<&[u8]> = raw.split(|byte| *byte == b' ').collect();
        if let (Some(diff), Some(blob)) = (diffs.last_mut(), words.get(3)) {
            diff.written.push((String::from_utf8_lossy(blob).into_owned(), path));
        }
    }
    diffs
}
