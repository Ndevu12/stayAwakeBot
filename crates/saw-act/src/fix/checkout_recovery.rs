//! Restores the operator's own files in the checkout from the clean version their git history proves.

use std::fs;
use std::path::Path;

use saw_git::history::GitRepo;
use saw_model::finding::{Confidence, Finding};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::build::FixParts;
use crate::remediation::file_history::RepositoryHistory;
use crate::remediation::remedies::LEGIT_CHANGES;
use crate::remediation::{Remedy, apply_recovery, apply_suggested, classify_recovery};

const CODE_LOADER: &str = "code-loader";

/// Restore each checkout file a confirmed code loader is in, naming the files restored.
/// A file is restored to its clean version in git, or loses only the loader when lines of your own followed that version.
pub fn recover_in_checkout(parts: &FixParts<'_>, repo: &Path, findings: &[Finding]) -> Vec<SurrogateText> {
    let objects = GitRepo::new(repo, parts.git, None);
    let history = RepositoryHistory { repo: &objects };
    let Ok(rollback) = parts.scratch.new_dir("the checkout's restored files", None) else { return Vec::new() };
    let mut restored: Vec<SurrogateText> = Vec::new();
    for finding in findings.iter().filter(|finding| finding.category == CODE_LOADER && finding.confidence == Confidence::Confirmed) {
        if restored.contains(&finding.path) {
            continue;
        }
        let written = match classify_recovery(repo, &history, finding, parts.fingerprints, None) {
            Ok(Remedy::Recovery(recovery)) => apply_recovery(repo, &recovery, &rollback, parts.fingerprints),
            Ok(Remedy::Suggested(strip)) if strip.reason == LEGIT_CHANGES => apply_suggested(repo, &strip, &rollback, parts.fingerprints),
            _ => continue,
        };
        if written.unwrap_or(false) {
            restored.push(finding.path.clone());
        }
    }
    let _ = fs::remove_dir_all(&rollback);
    restored
}
