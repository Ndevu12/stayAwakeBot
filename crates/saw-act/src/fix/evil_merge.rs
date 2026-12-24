//! A forged merge's part in a fix: the clean auto-merge of its parents, whether what it brought is still in the base, and the review entry it leaves.

use std::collections::BTreeMap;

use saw_git::history::reads::HistoryReads;
use saw_git::merge::Liveness;
use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::remediation::Manual;

/// Name the commit a forged-merge finding is keyed to, None for any other finding.
pub fn merge_sha(finding: &Finding) -> Option<String> {
    if finding.vector.as_deref() != Some("evil-merge") {
        return None;
    }
    finding.commit_sha.clone().or_else(|| Some(finding.path.with_surrogates_replaced()))
}

/// Name what a confirmed finding is reviewed as: the full commit of a forged merge, else its file.
pub fn review_identity(finding: &Finding) -> (&'static str, SurrogateText) {
    match merge_sha(finding) {
        Some(commit) => ("merge", SurrogateText::from(commit)),
        None => ("file", finding.path.clone()),
    }
}

/// Tell whether the blob a merge recorded at a path is still the blob the base holds.
pub fn liveness_at(history: &dyn HistoryReads, merge: &str, base: &str, path: &str) -> Liveness {
    let Some(at_merge) = history.blob_id_at(merge, path) else { return Liveness::Unknown };
    match history.blob_id_at(base, path) {
        None if history.tree_asked(base) => Liveness::Gone,
        None => Liveness::Unknown,
        Some(at_base) if at_base == at_merge => Liveness::Present,
        Some(_) => Liveness::Changed,
    }
}

/// Read a path's text in the clean auto-merge of a two-parent merge's parents, None when there is none.
pub fn clean_merge_blob(history: &dyn HistoryReads, merge: &str, path: &SurrogateText) -> Option<String> {
    let parents = history.objects().parents(merge)?;
    let [first, second] = parents.as_slice() else { return None };
    let replay = history.replay().ok()?;
    let merged = replay.merge_tree(first, second)?;
    let entry = replay.objects().entry_at(&merged.tree, path)??;
    replay.objects().blob_text(&entry.oid).filter(|text| !text.is_empty())
}

/// The clean auto-merge text of every path a forged merge among the findings brought.
pub fn merge_clean_texts(history: &dyn HistoryReads, findings: &[Finding]) -> BTreeMap<SurrogateText, String> {
    let mut clean = BTreeMap::new();
    for finding in findings {
        let Some(sha) = merge_sha(finding) else { continue };
        for related in &finding.related_paths {
            let path = SurrogateText::from(related.as_str());
            if clean.contains_key(&path) {
                continue;
            }
            if let Some(text) = clean_merge_blob(history, &sha, &path) {
                clean.insert(path, text);
            }
        }
    }
    clean
}

/// The manual-review entry for a confirmed finding still present after the fix, a forged merge told by whether what it brought is still in the base.
pub fn manual_for(finding: &Finding, location: &SurrogateText, history: &dyn HistoryReads, base: &str) -> Manual {
    let Some(sha) = merge_sha(finding) else {
        let (reason, action) = if finding.test {
            ("test-marker", "saw's harmless test marker. `saw fix` leaves it here: delete it when your rehearsal is over.")
        } else {
            ("residual", "Confirmed indicator still present after remediation — review and remove/recover manually.")
        };
        return Manual { path: location.clone(), signature_id: finding.signature_id.clone(), reason: reason.to_string(), action: SurrogateText::from(action), line: finding.line };
    };
    let related: Vec<String> = if finding.related_paths.is_empty() { finding.payload_paths.iter().map(SurrogateText::with_surrogates_replaced).collect() } else { finding.related_paths.clone() };
    let files = if related.is_empty() { "see evidence".to_string() } else { related.join(", ") };
    let states: Vec<Liveness> = related.iter().map(|path| liveness_at(history, &sha, base, path)).collect();
    let live: Vec<&str> = related.iter().zip(&states).filter(|(_, state)| **state == Liveness::Present).map(|(path, _)| path.as_str()).collect();
    let text = if !live.is_empty() {
        format!("Worm payload smuggled via this merge COMMIT (files: {files}). {} still carries it in the working tree. `saw fix` does not change past commits; `saw fix amend` replaces this one.", live.join(", "))
    } else if !related.is_empty() && states.iter().all(|state| *state == Liveness::Gone) {
        format!("Worm payload smuggled via this merge COMMIT (files: {files}); your working tree no longer carries it. `saw fix` does not change past commits, so this one stays — as does any clone, fork or tag of it. `saw fix amend` replaces it.")
    } else {
        format!("Worm payload smuggled via this merge COMMIT (files: {files}). Whether those files still carry it could not be established — do not treat the tree as clean. `saw fix` does not change past commits; `saw fix amend` replaces it.")
    };
    Manual { path: location.clone(), signature_id: finding.signature_id.clone(), reason: "evil-merge".to_string(), action: SurrogateText::from(text), line: finding.line }
}
