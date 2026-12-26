//! Recovering confirmed files from a clean version history or a forged merge's clean auto-merge proves, and the entries left for review.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use saw_git::history::deliveries::commit_named;
use saw_git::history::{GitHistory, GitRepo};
use saw_git::merge::Liveness;
use saw_model::finding::{Confidence, Finding};
use saw_platform::files::with_every_folder_there;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::base_history::BaseHistory;
use super::build::FixParts;
use super::build_parts::Applied;
use super::checkout_files::place_in;
use super::fix_folders::{FixFolder, FixFolders};
use super::evil_merge::{liveness_at, manual_for, merge_clean_texts, merge_sha, review_identity};
use crate::remediation::{Manual, Recovery, Remedy, Suggested, apply_recovery, classify_recovery, has_concealment_seam};

/// Where a recovery reads and writes: the repository, the ref of the base and the fix's folders.
pub struct Recovering<'a> {
    pub repo: &'a Path,
    pub baseref: &'a str,
    pub folders: &'a FixFolders,
}

/// Recover each code-loader file and each file a forged merge brought that a clean version proves, giving the computed strips left to try.
pub fn recover(parts: &FixParts<'_>, at: &Recovering<'_>, findings: &[Finding], applied: &mut Vec<Applied>, manual: &mut BTreeMap<SurrogateText, Manual>) -> Vec<Suggested> {
    let objects = GitRepo::new(at.repo, parts.git, None);
    let base = commit_named(&objects, at.baseref);
    let history = BaseHistory { repo: &objects, base: &base };
    let stored = GitHistory::new(at.repo, parts.git, None, parts.scratch);
    let merge_clean = merge_clean_texts(&stored, findings);
    let classify = |finding: &Finding| classify_recovery(&at.folders.holding(&finding.path).dir, &history, finding, parts.fingerprints, merge_clean.get(&finding.path).map(String::as_str));
    let recovered = |recovery: &Recovery| {
        let FixFolder { dir, rollback, .. } = at.folders.holding(&recovery.path);
        apply_recovery(dir, recovery, rollback, parts.fingerprints).unwrap_or(false)
    };
    let corroborated = |finding: &Finding| finding.category == "code-loader" && finding.confidence == Confidence::Confirmed;
    let mut ordered: Vec<&Finding> = findings.iter().collect();
    ordered.sort_by_key(|finding| if corroborated(finding) { 0 } else { 1 });
    let (mut seen, mut suggested) = (BTreeSet::new(), Vec::new());
    for finding in ordered {
        if seen.contains(&finding.path) {
            continue;
        }
        let strong = corroborated(finding);
        if !strong && !(finding.confidence == Confidence::Heuristic && has_seam(parts, &at.folders.holding(&finding.path).dir, finding)) {
            continue;
        }
        match classify(finding) {
            Ok(Remedy::Recovery(recovery)) if recovered(&recovery) => {
                seen.insert(finding.path.clone());
                applied.push(Applied::new("recover", &recovery.path, &recovery.label));
            }
            Ok(Remedy::Suggested(disp)) if strong => {
                seen.insert(finding.path.clone());
                suggested.push(disp);
            }
            Ok(Remedy::Manual(disp)) if strong => {
                manual.insert(disp.path.clone(), disp);
            }
            _ => {}
        }
    }
    for finding in findings {
        let Some(sha) = merge_sha(finding) else { continue };
        let removable = finding.confidence == Confidence::Confirmed && !finding.advisory_only;
        for related in &finding.related_paths {
            let path = related.clone();
            if seen.contains(&path) || liveness_at(&stored, &sha, &base, related) != Liveness::Present {
                continue;
            }
            let at_path = Finding { path: path.clone(), ..finding.clone() };
            match classify(&at_path) {
                Ok(Remedy::Recovery(recovery)) if removable && recovered(&recovery) => {
                    seen.insert(path);
                    applied.push(Applied::new("recover", &recovery.path, &recovery.label));
                }
                Ok(Remedy::Suggested(disp)) => {
                    seen.insert(path);
                    suggested.push(disp);
                }
                Ok(Remedy::Manual(disp)) => {
                    manual.insert(path, disp);
                }
                _ => {}
            }
        }
    }
    suggested
}

/// The entries left for a person: one per confirmed file or forged merge still found, and every confirmed forged merge the first scan named.
pub fn left_for_review(parts: &FixParts<'_>, repo: &Path, baseref: &str, residual: &[Finding], first: &[Finding], reviews: &mut BTreeMap<SurrogateText, Manual>) -> Vec<Manual> {
    let objects = GitRepo::new(repo, parts.git, None);
    let base = commit_named(&objects, baseref);
    let stored = GitHistory::new(repo, parts.git, None, parts.scratch);
    let mut identities: Vec<(&'static str, SurrogateText)> = residual.iter().map(review_identity).collect();
    identities.sort_by(|one, other| (&one.1, one.0).cmp(&(&other.1, other.0)));
    identities.dedup();
    let mut manual = Vec::new();
    let mut have = BTreeSet::new();
    for identity in identities {
        let taken = if identity.0 == "file" { reviews.remove(&identity.1) } else { None };
        let entry = taken.or_else(|| residual.iter().find(|finding| review_identity(finding) == identity).map(|finding| manual_for(finding, &identity.1, &stored, &base)));
        manual.extend(entry);
        have.insert(identity);
    }
    for finding in first.iter().filter(|finding| finding.confidence == Confidence::Confirmed && merge_sha(finding).is_some()) {
        let identity = review_identity(finding);
        if have.insert(identity.clone()) {
            manual.push(manual_for(finding, &identity.1, &stored, &base));
        }
    }
    manual
}

fn has_seam(parts: &FixParts<'_>, root: &Path, finding: &Finding) -> bool {
    let Some(Ok(bytes)) = place_in(root, &finding.path).map(|place| fs::read(with_every_folder_there(&place))) else { return false };
    has_concealment_seam(&String::from_utf8_lossy(&bytes), &finding.path.with_surrogates_replaced(), parts.fingerprints).unwrap_or(false)
}
