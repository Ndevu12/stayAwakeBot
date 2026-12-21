//! Chooses the remediation for one confirmed code-loader finding: recover the file from git, offer
//! a computed change for review, or defer to a person with a reason.

use std::path::Path;

use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::program_text::decoded_text;

use super::changes::under;
use super::file_history::FileHistory;
use super::loader_fingerprints::{LoaderFingerprints, carries_payload};
use super::recovery_proof::{file_extension, recovery_diff, safe_to_recover, shortened};
use super::remedies::{BORN_INFECTED, ClassifyError, INSPECT_FAILED, INTRINSIC_MATCH, LEGIT_CHANGES, MERGE_CLEAN_RECOVERED, Manual, NO_VCS, Recovery, Remedy, Suggested, UNTRACKED};
use super::seam::seam_strip;
use saw_detect::obfuscation::analyze_file;

const MERGE_ACTION: &str = "saw recovered this file to the clean version a proper 3-way merge would have produced — the evil merge introduced the payload beyond it. It derives from the merge's OTHER parent, not the first-parent history chain, so it is offered for REVIEW, not auto-applied: verify the restored content before merging; the original is kept for rollback.";
const SUGGESTED_ACTION: &str = "saw applied a computed payload-only strip to the review branch: it cuts the concealment-seam payload and keeps every other byte, and the kept code carries no payload or detectable exec sink. It is NOT git-corroborated (no clean committed version to compare against), so review that the kept code is untampered before merging — the original is kept for rollback and this change is not auto-merged.";

/// What the finding names: its path, signature and line.
struct Named<'f> {
    path: SurrogateText,
    shown: String,
    signature_id: &'f str,
    line: Option<u64>,
}

impl Named<'_> {
    fn manual(&self, reason: &str, action: SurrogateText) -> Manual {
        Manual { path: self.path.clone(), signature_id: self.signature_id.to_string(), reason: reason.into(), action, line: self.line }
    }

    fn suggested(&self, work: &str, excised: String, reason: &str, fingerprints: &LoaderFingerprints) -> Result<Remedy, ClassifyError> {
        Ok(Remedy::Suggested(Suggested {
            path: self.path.clone(), signature_id: self.signature_id.to_string(), reason: reason.into(), action: SUGGESTED_ACTION.into(),
            diff: recovery_diff(work, &excised, fingerprints)?, excised_text: excised, line: self.line, apply_mode: "seam".into(),
        }))
    }

    /// Offer a seam excision for review when one is safe, else keep the deferral.
    fn try_suggest(&self, work: &str, fingerprints: &LoaderFingerprints, fallback: Manual) -> Result<Remedy, ClassifyError> {
        match seam_strip(work, &file_extension(&self.shown), fingerprints)? {
            Some(excised) => self.suggested(work, excised, &fallback.reason, fingerprints),
            None => Ok(Remedy::Manual(fallback)),
        }
    }

    /// Offer the clean 3-way merge result for review when the file is it plus a payload-only append.
    fn merge_recovery(&self, work: &str, merge_clean: Option<&str>, fingerprints: &LoaderFingerprints) -> Result<Option<Remedy>, ClassifyError> {
        let Some(clean) = merge_clean.filter(|clean| !clean.is_empty()) else { return Ok(None) };
        if carries_payload(clean, fingerprints)? || !safe_to_recover(work, clean, fingerprints)? {
            return Ok(None);
        }
        Ok(Some(Remedy::Suggested(Suggested {
            path: self.path.clone(), signature_id: self.signature_id.to_string(), reason: MERGE_CLEAN_RECOVERED.into(), action: MERGE_ACTION.into(),
            diff: recovery_diff(work, clean, fingerprints)?, excised_text: clean.to_string(), line: self.line, apply_mode: "restore".into(),
        })))
    }
}

/// Decide how to remediate one confirmed code-loader finding in the repository at `root`.
pub fn classify_recovery(root: &Path, history: &dyn FileHistory, finding: &Finding, fingerprints: &LoaderFingerprints, merge_clean: Option<&str>) -> Result<Remedy, ClassifyError> {
    let named = Named { path: finding.path.clone(), shown: finding.path.with_surrogates_replaced(), signature_id: &finding.signature_id, line: finding.line };
    let target = under(root, &named.path).map_err(ClassifyError::Unreadable)?;
    let work = if target.exists() { decoded_text(&std::fs::read(&target).map_err(ClassifyError::Unreadable)?) } else { String::new() };
    if !history.is_repository() {
        let action = "Not a git repository — no clean version to recover. Review and remove the payload manually, or delete the file.";
        return named.try_suggest(&work, fingerprints, named.manual(NO_VCS, action.into()));
    }
    if !history.tracks(&finding.path) {
        let action = "Not tracked in git — no committed clean version to recover. Review and remove the payload, or delete the file.";
        return named.try_suggest(&work, fingerprints, named.manual(UNTRACKED, action.into()));
    }
    Ok(from_history(&named, history, finding, &work, fingerprints, merge_clean).unwrap_or_else(|| {
        let action = SurrogateText::surrounded("Could not read this file's git history to find a clean version. Inspect it manually and recover from a known-good commit: `git log -- ", &named.path, "`.");
        Remedy::Manual(named.manual(INSPECT_FAILED, action))
    }))
}

/// Choose from the file's first-parent history, None when the history or an analysis could not be read.
fn from_history(named: &Named<'_>, history: &dyn FileHistory, finding: &Finding, work: &str, fingerprints: &LoaderFingerprints, merge_clean: Option<&str>) -> Option<Remedy> {
    let mut clean = None;
    for commit in history.first_parent_commits(&finding.path)? {
        if !history.stores_path(&commit, &finding.path)? {
            continue;
        }
        let (_, text) = history.file_text_at(&commit, &finding.path)?;
        if !text.is_empty() && !carries_payload(&text, fingerprints).ok()? {
            clean = Some((commit, text));
            break;
        }
    }
    let (path, shown) = (&named.path, &named.shown);
    let Some((commit, clean_text)) = clean else {
        if let Some(merged) = named.merge_recovery(work, merge_clean, fingerprints).ok()? {
            return Some(merged);
        }
        if analyze_file(work, &file_extension(shown), false).ok()?.is_some() {
            let action = "No clean version in git history and the content is packed/obfuscated — likely born infected. Review and, if confirmed, remove it.";
            return named.try_suggest(work, fingerprints, named.manual(BORN_INFECTED, action.into())).ok();
        }
        let before = format!("No clean version in history, but it is a plain literal — likely intentional (test/research data). If so, allowlist `{}` for `", named.signature_id);
        let action = SurrogateText::surrounded(&before, path, "`.");
        return Some(Remedy::Manual(named.manual(INTRINSIC_MATCH, action)));
    };
    let summary = history.commit_summary(&commit);
    let short: String = commit.chars().take(7).collect();
    let label = format!("{short} (\"{}\", {})", shortened(&summary.subject, 40), summary.date.chars().take(10).collect::<String>());
    let recovery = |excised: bool| -> Option<Remedy> {
        let diff = recovery_diff(work, &clean_text, fingerprints).ok()?;
        Some(Remedy::Recovery(Recovery { path: path.clone(), clean_rev: commit.clone(), label: label.clone(), diff, clean_text: clean_text.clone(), excised }))
    };
    if safe_to_recover(work, &clean_text, fingerprints).ok()? {
        return recovery(false);
    }
    match seam_strip(work, &file_extension(shown), fingerprints).ok()? {
        Some(excised) if excised == clean_text => recovery(true),
        Some(excised) => named.suggested(work, excised, LEGIT_CHANGES, fingerprints).ok(),
        None => {
            let before = format!("Payload shares a line with real code and the payload-stripped file doesn't match a clean commit, and no safe concealment seam was found — can't auto-separate it. Delete just the payload run from that line, keeping the rest. Note `git checkout {short} -- ");
            let after = format!("` reverts the ENTIRE file to {short} (diff it first so you don't lose other edits made since then).");
            let action = SurrogateText::surrounded(&before, path, &after);
            Some(Remedy::Manual(named.manual(LEGIT_CHANGES, action)))
        }
    }
}
