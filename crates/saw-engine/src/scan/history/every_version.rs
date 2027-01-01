//! Judges every version a repository's history stores, every round read, and names each blob a
//! finding is on with the paths the history stores it at.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_detect::signatures::Signature;
use saw_model::finding::{Confidence, Finding};

use crate::scan::{LocalRun, LocalScan};

/// The matcher that judges the targets a history's links store.
const LINK_MATCHER: &str = "symlink";

/// One stored blob the judgement found something on, every path it is stored at and each finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgedBlob {
    pub blob: String,
    pub paths: BTreeSet<String>,
    pub findings: Vec<BlobFinding>,
}

/// One finding on a stored blob: the signature that named it, its category, its confidence and
/// whether its signature names a carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobFinding {
    pub signature_id: String,
    pub category: String,
    pub confidence: Confidence,
    pub carrier: bool,
}

/// Every blob the judgement of a repository's stored versions found something on, the paths it
/// could not read, a Git LFS pointer whose content the repository does not hold among them, and
/// whether every stored version was listed.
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
        let carriers = carrier_signatures(self.signatures.every_signature());
        let of_links = link_signatures(self.signatures.every_signature());
        let mut by_blob: BTreeMap<String, Vec<BlobFinding>> = BTreeMap::new();
        let mut unread = BTreeSet::new();
        let mut index = 0;
        while index == 0 || stored.round_len(index) > 0 {
            self.deadline.stop_if_passed();
            let round = self.judged_round(root, &stored, index);
            unread.extend(round.unread.iter().cloned());
            unread.extend(round.elsewhere.iter().map(|path| format!("{path}: its Git LFS content is not in the repository")));
            for finding in &round.findings {
                let path = finding.shown_path();
                let versions = at_path.get(path.as_ref()).copied().unwrap_or_default();
                if of_links.contains(&finding.signature_id) && versions.len() != 1 {
                    unread.insert(format!("{path}: a link's finding names no one version stored there"));
                } else if let Some(blob) = versions.get(if of_links.contains(&finding.signature_id) { 0 } else { index }) {
                    add_finding(&mut by_blob, blob, finding, &carriers);
                }
            }
            index += 1;
        }
        let beside = self.beside_another(root, &stored);
        unread.extend(beside.unread.iter().cloned());
        for (blob, finding) in &beside.confirmed {
            add_finding(&mut by_blob, blob, finding, &carriers);
        }
        let blobs = by_blob.into_iter().map(|(blob, findings)| JudgedBlob { paths: paths_of(stored.versions(), &blob), blob, findings }).collect();
        StoredJudgement { blobs, unread, enumerated: stored.enumerated() }
    }
}

/// Give the ids of the signatures that name a carrier, a later signature's word in place of an earlier one's.
fn carrier_signatures(signatures: Vec<&Signature>) -> BTreeSet<String> {
    let mut carriers = BTreeSet::new();
    for signature in signatures {
        if signature.is_a_carrier() {
            carriers.insert(signature.id());
        } else {
            carriers.remove(&signature.id());
        }
    }
    carriers
}

/// Give the ids of the signatures that judge what a link leads to.
fn link_signatures(signatures: Vec<&Signature>) -> BTreeSet<String> {
    signatures.into_iter().filter(|signature| signature.matcher() == LINK_MATCHER).map(Signature::id).collect()
}

fn add_finding(by_blob: &mut BTreeMap<String, Vec<BlobFinding>>, blob: &str, finding: &Finding, carriers: &BTreeSet<String>) {
    let carrier = carriers.contains(&finding.signature_id);
    let found = BlobFinding { signature_id: finding.signature_id.clone(), category: finding.category.clone(), confidence: finding.confidence, carrier };
    let kept = by_blob.entry(blob.to_string()).or_default();
    if !kept.contains(&found) {
        kept.push(found);
    }
}

fn paths_of(versions: &[(String, Vec<String>)], blob: &str) -> BTreeSet<String> {
    versions.iter().filter(|(_, ids)| ids.iter().any(|id| id == blob)).map(|(path, _)| path.clone()).collect()
}
