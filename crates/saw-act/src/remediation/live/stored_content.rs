//! Judges whether a blob git stores carries confirmed content at a path, each pair judged once.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use saw_git::Git;
use saw_git::working_tree::listed_entries::{Entry, blob};
use saw_utils::encodings::surrogate_text::SurrogateText;
use sha2::{Digest, Sha256};

use crate::remediation::oracle::ContentJudge;

/// Whether stored blobs confirm, remembering each verdict and the digest of each confirming blob.
pub struct StoredContent<'a> {
    git: &'a Git,
    repo: &'a Path,
    judge: &'a dyn ContentJudge,
    verdicts: RefCell<HashMap<(SurrogateText, String, String), Option<bool>>>,
    confirmed_digests: RefCell<HashSet<Vec<u8>>>,
}

impl<'a> StoredContent<'a> {
    /// Judge a repository's stored blobs through the judge.
    pub fn new(git: &'a Git, repo: &'a Path, judge: &'a dyn ContentJudge) -> StoredContent<'a> {
        StoredContent { git, repo, judge, verdicts: RefCell::default(), confirmed_digests: RefCell::default() }
    }

    /// Tell whether the blob an entry names confirms at a path, None when it could not be read, false for a folder or submodule.
    pub fn confirms(&self, path: &SurrogateText, entry: &Entry) -> Option<bool> {
        let (mode, object) = entry;
        if mode.starts_with("040") || mode.starts_with("160") {
            return Some(false);
        }
        let judged = (path.clone(), mode.clone(), object.clone());
        if let Some(known) = self.verdicts.borrow().get(&judged) {
            return *known;
        }
        let verdict = blob(self.git, self.repo, object).map(|bytes| {
            let confirms = self.judge.confirms(&bytes, &path.with_surrogates_replaced(), mode == "120000").is_some_and(|said| !said.is_empty());
            if confirms {
                self.confirmed_digests.borrow_mut().insert(Sha256::digest(&bytes).to_vec());
            }
            confirms
        });
        self.verdicts.borrow_mut().insert(judged, verdict);
        verdict
    }

    /// The SHA-256 digests of every blob found to confirm.
    pub fn confirmed_digests(&self) -> HashSet<Vec<u8>> {
        self.confirmed_digests.borrow().clone()
    }
}
