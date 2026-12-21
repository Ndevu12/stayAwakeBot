//! One repository's `saw fix amend`, as structure: the checks before its history is read, and the operator's checkout cleaned as `saw fix` cleans it.

use std::path::Path;

use saw_git::history::GitHistory;
use saw_git::history::reads::HistoryReads;
use saw_git::origin::origin_slug;
use saw_model::fix_report::amend_outcome::{AmendOutcome, Reason, refused};
use saw_model::fix_report::cause::Cause;

use crate::fix::{Checkout, FixParts, checkout_clauses, checkout_of};
use crate::remediation::git_settings::SettingsRemoval;
use crate::remediation::installed::lockfile_stays;
use crate::remediation::live::{CheckoutChoices, LiveCheckout, clean_checkout};
use crate::remediation::preserve::Checkout as LiveRepo;

/// What replacing past commits says while this build cannot yet do it.
pub const REWRITE_NOT_AVAILABLE: &str = "replacing past commits is not yet available in this build";

/// Amend the operator's checkout up to its history rewrite, cleaning the checkout after a refusal.
pub fn amend_operator_checkout(parts: &FixParts<'_>, repo: &Path, display: &str, token: Option<&str>) -> Result<AmendOutcome, String> {
    let is_repository = GitHistory::new(repo, parts.git, None, parts.scratch).is_git_repo();
    let outcome = first_refusal(parts, repo, display, token, is_repository).ok_or_else(|| REWRITE_NOT_AVAILABLE.to_string())?;
    if !is_repository {
        return Ok(outcome);
    }
    let (clauses, settled) = cleaned_checkout(parts, repo, false);
    Ok(outcome.with_checkout(clauses, settled))
}

/// Give the first check an amend of the operator's checkout fails: not a repository, no GitHub origin or no sign-in.
fn first_refusal(parts: &FixParts<'_>, repo: &Path, display: &str, token: Option<&str>, is_repository: bool) -> Option<AmendOutcome> {
    let refuse = |cause: Cause| Some(refused(display, Reason::bare(cause), "", Vec::new()));
    if !is_repository {
        return refuse(Cause::NotAGitRepository);
    }
    if origin_slug(parts.git, repo).is_none() {
        return refuse(Cause::NoRemote);
    }
    if token.is_none_or(|token| token.trim().is_empty()) {
        return refuse(Cause::NoCredential);
    }
    None
}

/// Clean the operator's checkout as `saw fix` does, giving the clauses that say what it did and whether it ended clean.
fn cleaned_checkout(parts: &FixParts<'_>, repo: &Path, base_confirmed: bool) -> (Vec<String>, bool) {
    let take_settings = |_: &[saw_model::finding::Finding]| SettingsRemoval::default();
    let live = LiveCheckout {
        checkout: LiveRepo { git: parts.git, repo, scratch: parts.scratch },
        scan: parts.reads,
        judge: parts.reads,
        markers: parts.markers,
        exclude_dirs: parts.exclude_dirs,
        max_file_bytes: parts.max_file_bytes,
        take_settings: &take_settings,
        remove_kept_copies: &|| (Vec::new(), Vec::new()),
        stamp: parts.stamp,
    };
    let remove_lockfiles = !lockfile_stays(parts.environment);
    let choices = CheckoutChoices { keep: parts.keep, lockfile_root: None, base_confirmed, remove_lockfiles, choose_dependencies: None };
    let checkout = clean_checkout(&live, &choices).unwrap_or_default();
    let (state, detail) = checkout_of(&checkout);
    (checkout_clauses(state, &detail), matches!(state, Checkout::Clean | Checkout::Cleaned))
}
