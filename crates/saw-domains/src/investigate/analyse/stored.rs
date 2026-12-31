//! Sorts the engine's judgement of a repository's stored blobs into what the rules read: the blobs a
//! worm carries, those of them that are a confirmed payload, and those left to review.

use std::collections::{BTreeMap, BTreeSet};

use saw_engine::scan::{BlobFinding, JudgedBlob, StoredJudgement};
use saw_model::finding::Confidence;

/// The signature that names a workflow that runs outsiders' code with the repository's secrets.
pub const WORKFLOW_RUNS_OUTSIDERS_CODE: &str = "workflow-injection-run";

/// What the rules read of a repository's stored blobs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredBlobs {
    /// Each blob a confirmed or residue finding names, with what the engine found on it.
    pub carried: BTreeMap<String, JudgedBlob>,
    /// The carried blobs a confirmed finding names.
    pub confirmed: BTreeSet<String>,
    /// Each blob only a heuristic finding names, none of it a weakness.
    pub review: BTreeMap<String, JudgedBlob>,
    /// The blobs that hold a workflow that runs outsiders' code with the repository's secrets.
    pub outsiders_workflows: BTreeSet<String>,
    /// How many stored versions the engine could not read, at least one when it could not list them all.
    pub unread_versions: u64,
}

impl StoredBlobs {
    /// Sort the engine's judgement of every stored blob, weaknesses left out of every state.
    pub fn of(judgement: &StoredJudgement) -> StoredBlobs {
        let mut sorted = StoredBlobs::default();
        for judged in &judgement.blobs {
            if judged.findings.iter().any(|finding| finding.signature_id == WORKFLOW_RUNS_OUTSIDERS_CODE) {
                sorted.outsiders_workflows.insert(judged.blob.clone());
            }
            let counted: Vec<&BlobFinding> = judged.findings.iter().filter(|finding| !finding.weakness).collect();
            let has = |confidence: Confidence| counted.iter().any(|finding| finding.confidence == confidence);
            if has(Confidence::Confirmed) || has(Confidence::Residue) {
                if has(Confidence::Confirmed) {
                    sorted.confirmed.insert(judged.blob.clone());
                }
                sorted.carried.insert(judged.blob.clone(), judged.clone());
            } else if has(Confidence::Heuristic) {
                sorted.review.insert(judged.blob.clone(), judged.clone());
            }
        }
        let unread = judgement.unread.len() as u64;
        sorted.unread_versions = if judgement.enumerated { unread } else { unread.max(1) };
        sorted
    }

    /// Give the ids of the carried blobs.
    pub fn carried_ids(&self) -> BTreeSet<String> {
        self.carried.keys().cloned().collect()
    }
}

/// Give the signatures that named a blob, weaknesses left out, each once.
pub fn signature_ids(judged: &JudgedBlob) -> Vec<String> {
    let named: BTreeSet<String> = judged.findings.iter().filter(|finding| !finding.weakness).map(|finding| finding.signature_id.clone()).collect();
    named.into_iter().collect()
}
