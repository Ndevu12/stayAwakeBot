//! Gives the rules the git facts of an opened evidence repository, read through saw-git.

use std::collections::BTreeSet;

use saw_git::evidence_repository::{EvidenceRepository, WrittenAgainstParent};
use sha2::{Digest, Sha256};

use super::commit_record::commit_facts;
use super::git_facts::{BlobFile, CommitFacts, GitFacts};

impl GitFacts for EvidenceRepository<'_> {
    fn refs(&self) -> Vec<(String, String)> {
        EvidenceRepository::refs(self)
    }

    fn refs_containing(&self, commits: &[String]) -> BTreeSet<String> {
        EvidenceRepository::refs_containing(self, commits)
    }

    fn brought(&self, after: &str, before: Option<&str>) -> BTreeSet<String> {
        EvidenceRepository::brought(self, after, before)
    }

    fn tree_blobs(&self, commit: &str) -> BTreeSet<String> {
        EvidenceRepository::tree_blobs(self, commit)
    }

    fn existing_commits(&self, ids: &[String]) -> BTreeSet<String> {
        EvidenceRepository::existing_commits(self, ids)
    }

    fn written_against_parents(&self) -> Vec<WrittenAgainstParent> {
        EvidenceRepository::written_against_parents(self)
    }

    fn commit(&self, id: &str) -> Option<CommitFacts> {
        commit_facts(&self.commit_object(id))
    }

    fn blob_file(&self, blob: &str) -> Option<BlobFile> {
        let content = self.blob_content(blob)?;
        let sha256 = Sha256::digest(&content).iter().map(|byte| format!("{byte:02x}")).collect();
        Some(BlobFile { bytes: content.len() as u64, sha256 })
    }
}
