//! Pushes a fix branch and opens or updates its one pull request. A refused push tries a fork, then
//! keeps the change in a patch and files the issue.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_model::fix_report::submit_result::{SubmitKind, SubmitResult};
use saw_platform::files::is_safe_write_target;
use saw_platform::network::Fetch;
use saw_platform::network::github::pulls::{authenticated_user, create_fork, repository};

use super::push_refusal::{PushFailure, classify_pr_refusal, classify_push_stderr};
use super::rolling::{IssueRequest, file_dedup_issue, open_or_update_pr};

/// How many times a new fork is looked for, and the wait between looks.
const FORK_LOOKS: usize = 10;
const FORK_LOOK_WAIT: Duration = Duration::from_secs(3);

/// The push refusals a fork would meet again, the fork not tried for them.
const NOT_FORKED_FOR: [&str; 5] = ["workflow_scope", "signed_commits", "auth", "occupied", "private_email"];

/// Pushes the fix branch, writes its commit to a patch, and waits between looks for a fork.
pub trait BranchPublisher {
    /// Push the fix branch to a GitHub repository. Gives nothing, or what git said.
    fn push(&self, slug: &str, branch: &str) -> Result<(), String>;
    /// Write the fix branch's commit to a patch.
    fn patch(&self, branch: &str) -> Option<String>;
    /// Wait before looking for a new fork again.
    fn pause(&self, wait: Duration);
}

/// What a submission sends with: GitHub's API, the publisher, the token and the folder patches go to.
pub struct Submission<'a> {
    pub fetch: Fetch<'a>,
    pub publisher: &'a dyn BranchPublisher,
    pub token: Option<&'a str>,
    pub patches_dir: &'a Path,
}

/// The change proposed: the repository, base and branch, the pull request's words, and the issue filed when it cannot be pushed.
pub struct ProposedChange<'a> {
    pub slug: &'a str,
    pub base: &'a str,
    pub branch: &'a str,
    pub title: &'a str,
    pub body: &'a str,
    pub issue: Option<&'a IssueRequest>,
}

/// Push the branch and open or update its pull request, walking fork, patch and issue when the push is refused.
pub fn submit_change_pr(submission: &Submission<'_>, change: &ProposedChange<'_>) -> SubmitResult {
    let (owner, name) = change.slug.split_once('/').unwrap_or((change.slug, ""));
    if let Err(said) = submission.publisher.push(change.slug, change.branch) {
        let mut failure = classify_push_stderr(&said);
        let forked = if NOT_FORKED_FOR.contains(&failure.reason.as_str()) { None } else { fork_and_pr(submission, change, owner, name) };
        if let Some(forked) = forked {
            if forked.kind != SubmitKind::Floor {
                return forked;
            }
            if let Some(reason) = forked.push_reason {
                failure = PushFailure { reason, detail: forked.push_detail };
            }
        }
        let patch_path = save_patch(submission, change);
        let issue_note = change.issue.and_then(|issue| file_dedup_issue(submission.fetch, owner, name, issue, submission.token));
        return SubmitResult { patch_path, issue_note, push_reason: Some(failure.reason), push_detail: failure.detail, ..SubmitResult::of(SubmitKind::Floor) };
    }
    match open_or_update_pr(submission.fetch, owner, name, None, change.branch, change.base, change.title, change.body, submission.token) {
        Ok(pull) => opened(SubmitKind::PullRequest, pull.number, pull.url, pull.updated, None),
        Err(refused) => SubmitResult { pr_reason: Some(classify_pr_refusal(refused.cause, &refused.detail)), ..SubmitResult::of(SubmitKind::PullRequestNotCreated) },
    }
}

fn opened(kind: SubmitKind, number: i64, url: String, updated: bool, fork_slug: Option<String>) -> SubmitResult {
    SubmitResult { number: u64::try_from(number).ok(), url, updated, fork_slug, ..SubmitResult::of(kind) }
}

/// Push to a fork under the token's account and open a cross-fork pull request. Gives none with no fork.
fn fork_and_pr(submission: &Submission<'_>, change: &ProposedChange<'_>, owner: &str, name: &str) -> Option<SubmitResult> {
    let (fetch, token) = (submission.fetch, submission.token);
    let me = authenticated_user(fetch, token).ok().and_then(|user| user.get("login")).and_then(|login| login.as_text().map(str::to_string))?;
    if me.is_empty() || me.to_lowercase() == owner.to_lowercase() {
        return None;
    }
    let fork = create_fork(fetch, owner, name, token).ok()?;
    let fork_slug = fork.get("full_name").and_then(|full| full.as_text().map(str::to_string)).filter(|full| full.contains('/'))?;
    let (fork_owner, fork_name) = fork_slug.split_once('/').unwrap_or_default();
    let ready = (0..FORK_LOOKS).any(|look| {
        let found = repository(fetch, fork_owner, fork_name, token).is_ok_and(|repo| repo.as_map().is_some());
        if !found && look + 1 < FORK_LOOKS {
            submission.publisher.pause(FORK_LOOK_WAIT);
        }
        found
    });
    let with_fork = |kind| SubmitResult { fork_slug: Some(fork_slug.clone()), ..SubmitResult::of(kind) };
    if !ready {
        return Some(with_fork(SubmitKind::ForkNotReady));
    }
    if let Err(said) = submission.publisher.push(&fork_slug, change.branch) {
        let failure = classify_push_stderr(&said);
        return Some(SubmitResult { push_reason: Some(failure.reason), push_detail: failure.detail, ..with_fork(SubmitKind::Floor) });
    }
    Some(match open_or_update_pr(fetch, owner, name, Some(fork_owner), change.branch, change.base, change.title, change.body, token) {
        Ok(pull) => opened(SubmitKind::ForkPullRequest, pull.number, pull.url, pull.updated, Some(fork_slug.clone())),
        Err(refused) => SubmitResult { pr_reason: Some(classify_pr_refusal(refused.cause, &refused.detail)), ..with_fork(SubmitKind::ForkPullRequestNotCreated) },
    })
}

/// Keep the fix commit in a patch in the patches folder, with no link on the way. Gives its path.
fn save_patch(submission: &Submission<'_>, change: &ProposedChange<'_>) -> Option<PathBuf> {
    let patch = submission.publisher.patch(change.branch)?;
    let folder = submission.patches_dir;
    if folder.is_symlink() || fs::create_dir_all(folder).is_err() {
        return None;
    }
    let destination = folder.join(format!("{}.patch", change.slug.replace('/', "-")));
    if !is_safe_write_target(&destination, folder) {
        return None;
    }
    fs::write(&destination, patch).ok().map(|()| destination)
}
