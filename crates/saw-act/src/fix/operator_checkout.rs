//! Clears the checkout the operator works in, the same way for `saw fix` and `saw fix amend`.

use std::path::Path;

use saw_model::finding::Finding;

use super::build::FixParts;
use super::checkout_recovery::recover_in_checkout;
use crate::remediation::kept_copies::remove_fixed;
use crate::remediation::live::{CheckoutChoices, CheckoutResult, LiveCheckout, clean_checkout};
use crate::remediation::preserve::Checkout;

const GIT_FOLDER: &str = ".git/";

/// Clear the operator's checkout of what a scan confirms, with its git settings and the copies an
/// older `saw fix` kept, and say what was left.
pub fn clean_operator_checkout(parts: &FixParts<'_>, repo: &Path, choices: &CheckoutChoices<'_>) -> CheckoutResult {
    let live = LiveCheckout {
        checkout: Checkout { git: parts.git, repo, scratch: parts.scratch },
        scan: parts.reads,
        judge: parts.judge,
        markers: parts.markers,
        exclude_dirs: parts.exclude_dirs,
        max_file_bytes: parts.max_file_bytes,
        take_settings: &|found: &[Finding]| parts.settings.take_out_payload_settings(repo, found),
        restore_own_files: &|found: &[Finding]| recover_in_checkout(parts, repo, found),
        remove_kept_copies: &|| remove_fixed(repo, parts.proven_copies),
        stamp: parts.stamp,
    };
    let mut cleaned = clean_checkout(&live, choices);
    if parts.cloned_by_saw {
        cleaned.suspicious.retain(|finding| !finding.path.view().starts_with(GIT_FOLDER));
    }
    cleaned
}
