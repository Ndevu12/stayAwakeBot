//! What submitting a fix established, in facts the caller renders.

use std::path::PathBuf;

/// How a submit ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitKind {
    /// Opened or updated a pull request on the repository itself.
    PullRequest,
    /// The branch was pushed, but GitHub did not open the pull request.
    PullRequestNotCreated,
    /// Opened or updated a pull request from a fork.
    ForkPullRequest,
    /// Forked, but the fork could not be read in time.
    ForkNotReady,
    /// Pushed to the fork, but GitHub did not open the pull request.
    ForkPullRequestNotCreated,
    /// The push was refused: a patch and an issue note record what was done instead.
    Floor,
}

/// The facts of one submit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitResult {
    pub kind: SubmitKind,
    /// Whether an existing pull request was updated.
    pub updated: bool,
    pub number: Option<u64>,
    pub url: String,
    pub fork_slug: Option<String>,
    pub patch_path: Option<PathBuf>,
    pub issue_note: Option<String>,
    /// The stable reason code of a refused push.
    pub push_reason: Option<String>,
    /// The stable reason code of a refused pull request.
    pub pr_reason: Option<String>,
    pub push_detail: String,
}

impl SubmitResult {
    /// Give a submit of one kind with no further facts.
    pub fn of(kind: SubmitKind) -> SubmitResult {
        SubmitResult {
            kind,
            updated: false,
            number: None,
            url: String::new(),
            fork_slug: None,
            patch_path: None,
            issue_note: None,
            push_reason: None,
            pr_reason: None,
            push_detail: String::new(),
        }
    }
}

/// One change applied on the fix branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedChange {
    pub action: String,
    pub path: String,
}

/// One finding left for a person to review, with why and what to do.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReviewItem {
    pub path: String,
    pub line: Option<u64>,
    pub signature_id: String,
    pub reason: String,
    pub action: String,
}

/// The label a de-duplicated notify issue carries.
pub const ISSUE_LABEL: &str = "stayawake-security";

/// The label a partial fix's pull request carries.
pub const PARTIAL_LABEL: &str = "security: partial";
