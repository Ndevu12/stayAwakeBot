//! Proposes a fix as one rolling pull request: the push, the pull request, its label, the fork and patch fallbacks, and the issue filed instead.

mod git_publisher;
mod push_refusal;
mod rolling;
mod submit;

pub use git_publisher::GitPublisher;
pub use push_refusal::{PushFailure, classify_pr_refusal, classify_push_stderr};
pub use rolling::{IssueRequest, RollingPull, file_dedup_issue, open_or_update_pr, reconcile_partial_label};
pub use submit::{BranchPublisher, ProposedChange, Submission, submit_change_pr};
