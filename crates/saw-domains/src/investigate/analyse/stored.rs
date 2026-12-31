//! Sorts the engine's judgement of a repository's stored blobs into what the rules read: the blobs a
//! worm carries, those of them that are a confirmed payload, and those left to review.

use std::collections::{BTreeMap, BTreeSet};

use saw_engine::scan::{JudgedBlob, StoredJudgement};
use saw_model::finding::Confidence;

/// The category of the signatures that name a workflow outsiders' events run with secrets.
pub const WORKFLOW_WEAKNESS: &str = "workflow-autorun";

/// What the rules read of a repository's stored blobs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredBlobs {
    /// Each blob a confirmed or residue finding names, with what the engine found on it.
    pub carried: BTreeMap<String, JudgedBlob>,
    /// The carried blobs a confirmed finding names.
    pub confirmed: BTreeSet<String>,
    /// The blobs only a heuristic finding names.
    pub review: BTreeSet<String>,
    /// The blobs a workflow weakness names.
    pub weaknesses: BTreeSet<String>,
}

impl StoredBlobs {
    /// Sort the engine's judgement of every stored blob.
    pub fn of(judgement: &StoredJudgement) -> StoredBlobs {
        let mut sorted = StoredBlobs::default();
        for judged in &judgement.blobs {
            let has = |confidence: Confidence| judged.findings.iter().any(|finding| finding.confidence == confidence);
            if judged.findings.iter().any(|finding| finding.category == WORKFLOW_WEAKNESS) {
                sorted.weaknesses.insert(judged.blob.clone());
            }
            if has(Confidence::Confirmed) || has(Confidence::Residue) {
                if has(Confidence::Confirmed) {
                    sorted.confirmed.insert(judged.blob.clone());
                }
                sorted.carried.insert(judged.blob.clone(), judged.clone());
            } else if has(Confidence::Heuristic) {
                sorted.review.insert(judged.blob.clone());
            }
        }
        sorted
    }

    /// Give the ids of the carried blobs.
    pub fn carried_ids(&self) -> BTreeSet<String> {
        self.carried.keys().cloned().collect()
    }

    /// Give the signatures that named a carried blob, each once.
    pub fn signature_ids(&self, blob: &str) -> Vec<String> {
        let named: BTreeSet<String> = self.carried.get(blob).map(|judged| judged.findings.iter().map(|finding| finding.signature_id.clone()).collect()).unwrap_or_default();
        named.into_iter().collect()
    }
}
