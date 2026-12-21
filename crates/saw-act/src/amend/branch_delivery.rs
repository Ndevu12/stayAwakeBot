//! Where a rewritten branch goes and how its push is judged: the branch itself unless protection
//! forbids a force-update, the remote read back after the push, and what the force-update leaves
//! reachable on GitHub.

use std::path::Path;

use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::history::deliveries::commit_named;
use saw_git::history_tips::whole_history::local_tags_at;
use saw_git::own_view::OwnView;
use saw_git::remote::{GithubCloner, force_update_head, publish_head, remote_head, remote_tags_at, what_the_remote_said};
use saw_model::fix_report::amend_outcome::{BranchResult, Reason};
use saw_model::fix_report::cause::Cause;
use saw_platform::network::Fetch;
use saw_platform::network::github::rewrite_authority::{fork_count, ref_protection};
use saw_platform::sandbox::scratch::Scratch;

use crate::pull_request::classify_push_stderr;

/// A push substituted for the transport: the branch, where it goes and the lease, giving what the remote said on a refusal.
pub type Pusher<'p> = &'p dyn Fn(&str, &str, Option<&str>) -> Result<(), String>;

/// The repository a branch is pushed from and how GitHub is reached.
pub struct PushFrom<'a> {
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub repo: &'a Path,
    pub slug: &'a str,
    pub token: Option<&'a str>,
    pub cloner: &'a GithubCloner<'a>,
    pub fetch: Fetch<'a>,
    pub pusher: Option<Pusher<'a>>,
}

/// Where a branch's rewritten history goes: the branch when a force-update is allowed, else an aside branch and why.
pub fn destination(from: &PushFrom<'_>, branch: &str, sha12: &str) -> (String, Option<Reason>) {
    let protection = ref_protection(from.fetch, from.slug, branch, from.token);
    if protection.protected == Some(false) || protection.allows_force_push == Some(true) {
        return (branch.to_string(), None);
    }
    let cause = if protection.allows_force_push == Some(false) { Cause::BranchProtected } else { Cause::ProtectionUnknown };
    let aside = format!("security/amend-{sha12}");
    let reason = Reason::with(cause, &aside, "");
    (aside, Some(reason))
}

/// Push one rewritten branch and read the remote back, giving whether it was force-updated and why not.
pub fn force_update_branch(from: &PushFrom<'_>, branch: &str, lease: Option<&str>, sha12: &str, committed_under_noreply: bool) -> BranchResult {
    let (dest, aside) = destination(from, branch, sha12);
    let pushed = match (from.pusher, aside.is_none(), lease) {
        (Some(pusher), _, _) => pusher(branch, &dest, lease),
        (None, true, Some(lease)) => force_update_head(from.git, from.scratch, from.cloner, from.repo, from.slug, branch, lease),
        (None, _, _) => publish_head(from.git, from.scratch, from.cloner, from.repo, from.slug, branch, Some(&dest)),
    };
    let result = |updated: bool, reason: Option<Reason>| BranchResult { name: branch.to_string(), force_updated: updated, reason };
    if let Err(said) = pushed {
        return result(false, Some(push_refusal(branch, &said, committed_under_noreply)));
    }
    if aside.is_some() {
        return result(false, aside);
    }
    if from.pusher.is_some() {
        return result(true, None);
    }
    let local = commit_named(&GitRepo::new(from.repo, from.git, None), &format!("refs/heads/{branch}"));
    match remote_head(from.cloner, from.slug, branch) {
        Some(Some(remote)) if !local.is_empty() && remote == local => result(true, None),
        None => result(false, Some(Reason::with(Cause::PushNotConfirmed, branch, ""))),
        Some(_) => result(false, Some(Reason::with(Cause::RemoteDidNotMove, branch, ""))),
    }
}

/// Why the push of a branch was refused, with what the remote said unless it is about a private address.
fn push_refusal(branch: &str, said: &str, committed_under_noreply: bool) -> Reason {
    if classify_push_stderr(said).reason == "private_email" {
        let cause = if committed_under_noreply { Cause::PushRefusedAuthorAddressPrivate } else { Cause::PushRefusedPrivateEmail };
        return Reason::with(cause, branch, "");
    }
    Reason { said: what_the_remote_said(said), ..Reason::with(Cause::PushRefused, branch, "") }
}

/// What the force-update leaves reachable: the old objects, tags still at a replaced commit, and forks.
pub fn survivors(from: &PushFrom<'_>, olds: &[String]) -> Vec<Reason> {
    let mut reasons = vec![Reason::bare(Cause::PreviousObjectsUncollected)];
    let mut tags = local_tags_at(&OwnView::new(from.git, None, from.repo), olds);
    let remote = remote_tags_at(from.cloner, from.slug, olds);
    let established = remote.is_some();
    tags.extend(remote.unwrap_or_default());
    tags.sort();
    tags.dedup();
    if !tags.is_empty() {
        reasons.push(Reason::with(Cause::TagsAtReplacedCommit, &tags.join(", "), ""));
    } else if !established {
        reasons.push(Reason::bare(Cause::TagsNotEstablished));
    }
    match fork_count(from.fetch, from.slug, from.token) {
        None => reasons.push(Reason::bare(Cause::ForksNotEstablished)),
        Some(0) => {}
        Some(forks) => reasons.push(Reason::with(Cause::ForksExist, &forks.to_string(), "")),
    }
    reasons
}
