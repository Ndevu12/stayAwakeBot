//! The checks one repository's `saw fix amend` passes before its history is read: a repository with
//! a GitHub origin, a sign-in that may rewrite it, its whole history, fresh origin refs and branches
//! that each name a commit.

use std::path::Path;

use saw_git::Git;
use saw_git::history_tips::whole_history::{holds_its_history, unreadable_branch_refs};
use saw_git::origin::origin_slug;
use saw_git::own_view::OwnView;
use saw_git::remote::{GithubCloner, GithubToken, fetch_refs};
use saw_model::fix_report::cause::Cause;
use saw_platform::network::Fetch;
use saw_platform::network::github::rewrite_authority::may_rewrite;
use saw_platform::sandbox::scratch::Scratch;

/// How an amend reaches GitHub: the API fetch and the operator's own session for the authority check.
#[derive(Clone, Copy)]
pub struct GithubReach<'a> {
    pub fetch: Fetch<'a>,
    pub identity_fallback: Option<&'a str>,
}

/// The first gate a repository fails, as its cause and detail, or its GitHub slug when it passes them all.
pub fn first_failed_gate(git: &Git, scratch: &Scratch, repo: &Path, token: Option<&str>, github: &GithubReach<'_>) -> Result<String, (Cause, String)> {
    let failed = |cause: Cause, detail: &str| Err((cause, detail.to_string()));
    let Some(slug) = origin_slug(git, repo) else { return failed(Cause::NoRemote, "") };
    let Some(token) = token.filter(|token| !token.trim().is_empty()) else { return failed(Cause::NoCredential, "") };
    let permitted = may_rewrite(github.fetch, &slug, Some(token), github.identity_fallback);
    if !permitted.permitted {
        let detail = if permitted.detail.is_empty() { &permitted.reason } else { &permitted.detail };
        return failed(Cause::NotPermittedToRewrite, detail);
    }
    let view = OwnView::new(git, None, repo);
    if !holds_its_history(&view) {
        return failed(Cause::HistoryIncomplete, "");
    }
    let cloner = GithubCloner::new(git, Some(GithubToken::new(token.to_string())));
    if let Err(reason) = fetch_refs(git, scratch, &cloner, repo, Some(&GithubToken::new(token.to_string()))) {
        return failed(Cause::RemoteRefsUnreadable, &reason);
    }
    match unreadable_branch_refs(&view) {
        None => failed(Cause::HistoryUnreadable, "the branches of this repository"),
        Some(broken) if !broken.is_empty() => failed(Cause::BranchNamesNoCommit, &broken.join(", ")),
        Some(_) => Ok(slug),
    }
}
