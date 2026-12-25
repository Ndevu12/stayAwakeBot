//! Proposes a fix as one rolling pull request: the push, the pull request, its label, the fork and patch fallbacks, and the issue filed instead.

mod close;
mod github_publisher;
mod push_refusal;
mod repository_token;
mod sign_in_check;
mod rolling;
mod submit;

pub use close::close_fix_pull_requests;
pub use github_publisher::GithubPublisher;
pub use push_refusal::{PushFailure, classify_pr_refusal, classify_push_stderr};
pub use repository_token::token_for_repository;
pub use rolling::{IssueRequest, RollingPull, file_dedup_issue, open_or_update_pr, reconcile_partial_label};
pub use sign_in_check::{OPEN_FIX_PULL_REQUESTS, REPLACE_INFECTED_COMMITS, SignInPurpose, open_fix_pull_requests_refusal, sign_in_refusal};
pub use submit::{BranchPublisher, ProposedChange, Submission, submit_change_pr};
