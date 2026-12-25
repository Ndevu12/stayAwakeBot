//! Names why git refused a push or GitHub refused a pull request, as stable reason codes.

use saw_platform::network::github::ReadCause;

/// A refused push: the reason code and what git said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushFailure {
    pub reason: String,
    pub detail: String,
}

impl PushFailure {
    fn new(reason: &str, detail: &str) -> PushFailure {
        PushFailure { reason: reason.to_string(), detail: detail.to_string() }
    }
}

/// What GitHub says when a repository keeps GitHub Actions from opening pull requests.
const ACTIONS_MAY_NOT_OPEN_PULL_REQUESTS: &str = "not permitted to create or approve pull requests";

/// Name why GitHub refused to open or update a pull request, from the request's cause and GitHub's message.
pub fn classify_pr_refusal(cause: ReadCause, message: &str) -> String {
    if cause == ReadCause::Forbidden && message.to_lowercase().contains(ACTIONS_MAY_NOT_OPEN_PULL_REQUESTS) {
        return "actions-may-not-open-pull-requests".into();
    }
    match cause {
        ReadCause::Forbidden => "forbidden",
        ReadCause::Unauthorized => "auth",
        ReadCause::Network => "network",
        ReadCause::RateLimited => "rate_limited",
        ReadCause::NotFound | ReadCause::HttpError => "unknown",
    }
    .into()
}

/// Tell whether the text holds any of the phrases.
fn any(text: &str, phrases: &[&str]) -> bool {
    phrases.iter().any(|phrase| text.contains(phrase))
}

/// Name why git refused a push, from what it wrote on its error stream.
pub fn classify_push_stderr(stderr: &str) -> PushFailure {
    let text = stderr.trim();
    let low = text.to_lowercase();
    let reason = if text.is_empty() {
        "unknown"
    } else if any(&low, &["gh007", "email privacy restrictions"]) {
        "private_email"
    } else if any(&low, &["gh013", "gh006", "repository rule violations", "non-fast-forward", "fetch first", "declined", "updates were rejected"]) {
        "occupied"
    } else if any(&low, &["without `workflow` scope", "without workflow scope", "without `workflows` permission", "without workflows permission", "create or update workflow"]) {
        "workflow_scope"
    } else if low.contains("signed") && low.contains("commit") {
        "signed_commits"
    } else if any(&low, &["authentication failed", "invalid username", "read username for", "403"]) {
        if low.contains("workflow") {
            "workflow_scope"
        } else if any(&low, &["authentication failed", "invalid username", "read username for"]) {
            "auth"
        } else {
            "forbidden"
        }
    } else if any(&low, &["could not resolve host", "timed out", "ssl"]) {
        "network"
    } else if any(&low, &["permission", "denied", "read-only"]) {
        "forbidden"
    } else {
        "unknown"
    };
    PushFailure::new(reason, text)
}
