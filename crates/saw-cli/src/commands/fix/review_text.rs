//! The review lists a fix leaves on the terminal stream, written by the fix report.

use saw_act::fix::ReviewText;
use saw_act::remediation::{Manual, Suggested};
use saw_model::finding::Finding;
use saw_model::fix_report::submit_result::ReviewItem;
use saw_present::fix_report::review_lines::{REVIEW_LIMIT, computed_review_lines, manual_review_lines, suspicious_review_lines};

/// Writes the review lists through the fix report.
pub struct ReportedReview;

impl ReviewText for ReportedReview {
    fn manual(&self, manual: &[Manual]) -> String {
        let items: Vec<ReviewItem> = manual.iter().map(|item| review_item(&item.path.with_surrogates_replaced(), item.line, &item.signature_id, &item.reason, &item.action.with_surrogates_replaced())).collect();
        manual_review_lines(&items, REVIEW_LIMIT)
    }

    fn computed(&self, computed: &[Suggested]) -> String {
        let items: Vec<ReviewItem> = computed.iter().map(|item| review_item(&item.path.with_surrogates_replaced(), item.line, &item.signature_id, &item.reason, &item.action.with_surrogates_replaced())).collect();
        computed_review_lines(&items, REVIEW_LIMIT)
    }

    fn suspicious(&self, suspicious: &[Finding]) -> String {
        suspicious_review_lines(suspicious, REVIEW_LIMIT)
    }
}

fn review_item(path: &str, line: Option<u64>, signature_id: &str, reason: &str, action: &str) -> ReviewItem {
    ReviewItem { path: path.to_string(), line, signature_id: signature_id.to_string(), reason: reason.to_string(), action: action.to_string() }
}
