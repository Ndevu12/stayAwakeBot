//! What a fix sent for a pull request says, written by the fix report: the body, the issue and the outcome line.

use saw_act::fix::branches::passed_over_fix_branches;
use saw_act::fix::{BuiltFix, PullRequestText, told_in_a_pull_request};
use saw_act::pull_request::IssueRequest;
use saw_git::naming::SIBLING_LIMIT;
use saw_model::finding::Finding;
use saw_model::fix_report::submit_result::{AppliedChange, ReviewItem, SubmitResult};
use saw_present::fix_report::issue_body::issue_spec;
use saw_present::fix_report::pr_body::{PrBodyParts, pr_body};
use saw_present::fix_report::submit_text::{passed_over_lines, render_submit};

/// Writes the pull request, the issue and the outcome line through the fix report.
pub struct ReportedPullRequest;

impl PullRequestText for ReportedPullRequest {
    fn body(&self, slug: &str, fix: &BuiltFix) -> String {
        let changes: Vec<AppliedChange> = fix.applied.iter().map(|applied| AppliedChange { action: applied.action.clone(), path: applied.path.with_surrogates_replaced() }).collect();
        let computed: Vec<ReviewItem> = fix.computed.iter().map(|item| review_item(&item.path.with_surrogates_replaced(), item.line, &item.signature_id, &item.reason, &item.action.with_surrogates_replaced())).collect();
        let manual: Vec<ReviewItem> = fix.manual.iter().map(told_in_a_pull_request).map(|item| review_item(&item.path.with_surrogates_replaced(), item.line, &item.signature_id, &item.reason, &item.action.with_surrogates_replaced())).collect();
        let parts = PrBodyParts { computed: &computed, suspicious: &fix.suspicious, manual: &manual, findings: &fix.findings, advisories: &fix.advisories, base: &fix.base, left_out: &fix.checkout.left_out };
        pr_body(slug, &changes, &parts)
    }

    fn issue(&self, owner: &str, name: &str, findings: &[Finding]) -> IssueRequest {
        let spec = issue_spec(owner, name, findings);
        IssueRequest { title: spec.title, body: spec.body, label: spec.label }
    }

    fn submitted(&self, result: &SubmitResult, slug: &str, base: &str, partial: bool, branch: &str) -> String {
        let passed = passed_over_fix_branches(base, branch, SIBLING_LIMIT);
        render_submit(result, slug, base, partial, branch) + &passed_over_lines(slug, base, branch, &passed)
    }
}

fn review_item(path: &str, line: Option<u64>, signature_id: &str, reason: &str, action: &str) -> ReviewItem {
    ReviewItem { path: path.to_string(), line, signature_id: signature_id.to_string(), reason: reason.to_string(), action: action.to_string() }
}
