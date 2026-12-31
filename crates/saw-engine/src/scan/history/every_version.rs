//! Judges every version a repository's history stores, every round read, and names each blob a
//! finding is on with the paths the history stores it at.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use saw_model::finding::{Confidence, Finding};

use crate::scan::{LocalRun, LocalScan};

/// One stored blob the judgement found something on, every path it is stored at and each finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgedBlob {
    pub blob: String,
    pub paths: BTreeSet<String>,
    pub findings: Vec<BlobFinding>,
}

/// One finding on a stored blob: the signature that named it, its category, its confidence and
/// whether its signature claims a weakness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobFinding {
    pub signature_id: String,
    pub category: String,
    pub confidence: Confidence,
    pub weakness: bool,
}

/// The claim a signature makes when its finding is a weakness.
const WEAKNESS_CLAIM: &str = "weakness";

/// Every blob the judgement of a repository's stored versions found something on, the paths it
/// could not read, and whether every stored version was listed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredJudgement {
    pub blobs: Vec<JudgedBlob>,
    pub unread: BTreeSet<String>,
    pub enumerated: bool,
}

impl LocalRun<'_> {
    /// Judge every version the repository at `root` stores, every round read, by blob.
    pub fn stored_judgement(&self, root: &Path) -> StoredJudgement {
        self.scanning(|scan| scan.stored_judgement(root))
    }
}

impl LocalScan<'_> {
    fn stored_judgement(&self, root: &Path) -> StoredJudgement {
        let Some(stored) = self.stored_rounds(root) else { return StoredJudgement::default() };
        let at_path: BTreeMap<&str, &[String]> = stored.versions().iter().map(|(path, ids)| (path.as_str(), ids.as_slice())).collect();
        let mut by_blob: BTreeMap<String, Vec<BlobFinding>> = BTreeMap::new();
        let weaknesses = self.weakness_signatures();
        let mut unread = BTreeSet::new();
        let mut index = 0;
        while index == 0 || stored.round_len(index) > 0 {
            self.deadline.stop_if_passed();
            let round = self.judged_round(root, &stored, index);
            unread.extend(round.unread.iter().cloned());
            for finding in &round.findings {
                if let Some(blob) = at_path.get(finding.shown_path().as_ref()).and_then(|ids| ids.get(index)) {
                    add_finding(&mut by_blob, blob, finding, &weaknesses);
                }
            }
            index += 1;
        }
        let beside = self.beside_another(root, &stored);
        unread.extend(beside.unread.iter().cloned());
        for (blob, finding) in &beside.confirmed {
            add_finding(&mut by_blob, blob, finding, &weaknesses);
        }
        let blobs = by_blob.into_iter().map(|(blob, findings)| JudgedBlob { paths: paths_of(stored.versions(), &blob), blob, findings }).collect();
        StoredJudgement { blobs, unread, enumerated: stored.enumerated() }
    }

    /// Name the signatures that claim a weakness, a later signature's claim in place of an earlier one's.
    fn weakness_signatures(&self) -> HashSet<String> {
        let mut weaknesses = HashSet::new();
        for signature in self.signatures.every_signature() {
            if signature.text("claim") == Some(WEAKNESS_CLAIM) {
                weaknesses.insert(signature.id());
            } else {
                weaknesses.remove(&signature.id());
            }
        }
        weaknesses
    }
}

fn add_finding(by_blob: &mut BTreeMap<String, Vec<BlobFinding>>, blob: &str, finding: &Finding, weaknesses: &HashSet<String>) {
    let weakness = weaknesses.contains(&finding.signature_id);
    let found = BlobFinding { signature_id: finding.signature_id.clone(), category: finding.category.clone(), confidence: finding.confidence, weakness };
    let kept = by_blob.entry(blob.to_string()).or_default();
    if !kept.contains(&found) {
        kept.push(found);
    }
}

fn paths_of(versions: &[(String, Vec<String>)], blob: &str) -> BTreeSet<String> {
    versions.iter().filter(|(_, ids)| ids.iter().any(|id| id == blob)).map(|(path, _)| path.clone()).collect()
}
