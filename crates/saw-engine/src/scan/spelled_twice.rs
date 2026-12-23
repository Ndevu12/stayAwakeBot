//! Keeps one finding of a file read under two spellings of its name.

use saw_detect::matchers::FilePath;

use crate::judge::Evidence;

/// Drop each finding under git's name for a file that the same check also gave under the name the disk lists.
pub fn told_once(evidence: &mut Evidence, respelled: &[(FilePath, FilePath)]) {
    if respelled.is_empty() {
        return;
    }
    for found in evidence.by_matcher.values_mut() {
        let told: Vec<_> = found.iter().map(|finding| (finding.path.clone(), finding.signature_id.clone(), finding.line)).collect();
        found.retain(|finding| {
            let listed = respelled.iter().find(|(name, _)| *name.exact() == finding.path).map(|(_, listed)| listed.exact().clone());
            !listed.is_some_and(|listed| told.contains(&(listed, finding.signature_id.clone(), finding.line)))
        });
    }
}
