//! The bounded lists of findings `saw fix` leaves for review on its terminal stream: where each is,
//! why, and what to do, never its bytes.

use saw_model::finding::Finding;
use saw_model::fix_report::submit_result::ReviewItem;
use saw_utils::safe_text::{self, PLAIN_LIMIT};

use super::safe::{finding_location, location, plain};

/// The most items a review list shows when the caller names no limit.
pub const REVIEW_LIMIT: usize = 20;

/// Write a bounded list of review items under a header.
fn review_lines(items: &[ReviewItem], header: &str, limit: usize) -> String {
    if items.is_empty() {
        return String::new();
    }
    let mut lines = vec![String::new(), format!("    {header}")];
    for item in items.iter().take(limit) {
        lines.push(format!("      • {}  ({})", plain(&location(&item.path, item.line), PLAIN_LIMIT), plain(&item.reason, 40)));
        let action = plain(&item.action, 300);
        if !action.is_empty() {
            lines.push(format!("        {action}"));
        }
    }
    if items.len() > limit {
        lines.push(format!("      …and {} more", items.len() - limit));
    }
    lines.join("\n")
}

/// List the confirmed findings with no safe fix, each with the command to inspect before running.
pub fn manual_review_lines(manual: &[ReviewItem], limit: usize) -> String {
    review_lines(manual, "Manual review needed (inspect before running any command):", limit)
}

/// List the computed strips applied without git's corroboration, to review before merging.
pub fn computed_review_lines(computed: &[ReviewItem], limit: usize) -> String {
    review_lines(computed, "Computed strips applied — REVIEW the kept code before merging:", limit)
}

/// List the heuristic findings `saw fix` does not remediate, pointing at `saw scan`.
pub fn suspicious_review_lines(suspicious: &[Finding], limit: usize) -> String {
    if suspicious.is_empty() {
        return String::new();
    }
    let header = "    Suspicious (heuristic) — review, not auto-remediable (not asserted as malware; `saw scan` to inspect):";
    let mut lines = vec![String::new(), header.to_string()];
    for finding in suspicious.iter().take(limit) {
        let place = safe_text::plain(&finding_location(finding), PLAIN_LIMIT);
        lines.push(format!("      • {place}  ({})", plain(&finding.signature_id, 40)));
    }
    if suspicious.len() > limit {
        lines.push(format!("      …and {} more", suspicious.len() - limit));
    }
    lines.join("\n")
}
