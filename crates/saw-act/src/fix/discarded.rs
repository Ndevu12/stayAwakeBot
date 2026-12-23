//! Deletes the fix branches `saw fix` left in a checkout and on its origin, never one that holds a commit saw did not make or that a checkout has checked out.

use std::path::Path;

use saw_git::Git;
use saw_git::branch_deletion::{
    BranchTip, CommitMakers, branches_starting, commits_past, delete_unheld_branch, holds_commits, holds_part_of_its_history, is_checked_out, local_and_fetched_branches,
};
use saw_git::origin::origin_url;
use saw_git::remote::origin_address;
use saw_model::fix_branch::{FIX_BRANCH, names_a_fix_branch, without_its_number};
use saw_model::fix_report::discarded::every_branch_settled;
use saw_model::fix_report::kept_branch::{KeptBranch, KeptFor, Place};
use saw_platform::network::Fetch;
use saw_platform::network::github::compared::{commits_past as commits_past_on_github, default_branch};
use saw_utils::data_value::Value;

use super::branches::fix_branch_for;
use super::fix_checkout::FIX_AUTHOR;

/// The name and email GitHub commits its merges and rebases under.
const GITHUB_COMMITTER: (&str, &str) = ("GitHub", "noreply@github.com");

/// The origin's copies of the fix branches.
pub trait OriginCopies {
    /// List the origin's branches, none when the origin could not be listed.
    fn listed(&self) -> Option<Vec<BranchTip>>;
    /// Delete one of the origin's branches while it names the commit listed, telling whether it is gone.
    fn deleted(&self, branch: &BranchTip) -> bool;
}

/// What deleting a checkout's fix branches did: each branch deleted, not deleted and kept, whether the origin went unchecked, whether it is one
/// saw contacts, and whether it held none.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DiscardedBranches {
    pub deleted: Vec<String>,
    pub failed: Vec<String>,
    pub kept: Vec<KeptBranch>,
    pub origin_unchecked: bool,
    pub origin_gave_no_answer: bool,
    pub never_pushed: bool,
}

impl DiscardedBranches {
    /// Tell whether each fix branch was settled, in the checkout and on an origin saw contacts.
    pub fn complete(&self) -> bool {
        every_branch_settled(&self.failed, &self.kept) && !self.origin_gave_no_answer
    }

    /// Tell whether a local fix branch could not be deleted.
    pub fn kept_a_local_branch(&self) -> bool {
        self.failed.iter().any(|branch| branch.starts_with("local "))
    }
}

/// Tell whether a commit is saw's, or a merge GitHub made.
fn is_not_the_operators(commit: &CommitMakers) -> bool {
    let by_github = (commit.committer_name.as_str(), commit.committer.as_str()) == GITHUB_COMMITTER;
    match commit.parents {
        0 => false,
        1 => commit.author == FIX_AUTHOR.1 && (commit.committer == FIX_AUTHOR.1 || by_github),
        _ => by_github,
    }
}

/// A checkout, and the commits its other branches and its origin's hold.
struct Judged<'a> {
    git: &'a Git,
    repo: &'a Path,
    /// The commits the origin lists for its other branches.
    on_origin: Vec<String>,
    held: Vec<String>,
}

impl<'a> Judged<'a> {
    /// Read what the other branches hold, a fetched copy counting while the origin lists its branch or cannot be listed.
    fn read(git: &'a Git, repo: &'a Path, listed: Option<&[BranchTip]>) -> Judged<'a> {
        let commits = |tips: &[BranchTip]| tips.iter().filter(|tip| !names_a_fix_branch(&tip.name)).map(|tip| tip.commit.clone()).collect::<Vec<_>>();
        let (local, mut fetched) = local_and_fetched_branches(git, repo).unwrap_or_default();
        fetched.retain(|copy| listed.is_none_or(|listed| listed.iter().any(|branch| branch.name == copy.name)));
        let on_origin = commits(listed.unwrap_or_default());
        let held = [commits(&local), commits(&fetched), on_origin.clone()].concat();
        Judged { git, repo, on_origin, held }
    }

    /// Say what keeps a branch from being deleted, None when it holds only saw's commits, GitHub's merges and what another branch holds.
    fn kept_for(&self, place: Place, tip: &BranchTip) -> Option<KeptFor> {
        let (git, repo, local) = (self.git, self.repo, place == Place::Local);
        if !holds_commits(git, repo, std::slice::from_ref(&tip.commit)) {
            return Some(if local { KeptFor::HistoryUnread } else { KeptFor::BranchesNotFetched });
        }
        let Some(commits) = commits_past(git, repo, &tip.commit, &self.held) else { return Some(KeptFor::HistoryUnread) };
        if commits.iter().all(is_not_the_operators) {
            return None;
        }
        Some(if holds_part_of_its_history(git, repo) {
            KeptFor::HistoryCutShort { names_an_origin: origin_url(git, repo).is_some() }
        } else if !self.on_origin.is_empty() && !holds_commits(git, repo, &self.on_origin) {
            KeptFor::BranchesNotFetched
        } else {
            KeptFor::OwnCommits { checked_out: local && is_checked_out(git, repo, &tip.name) != Some(false) }
        })
    }
}

/// Delete a checkout's local fix branches, then the copies its origin lists, keeping each that holds a commit of the operator's.
pub fn discard_fix_branches(git: &Git, repo: &Path, origin: Option<&dyn OriginCopies>) -> DiscardedBranches {
    let mut done = DiscardedBranches::default();
    let listed = origin.and_then(OriginCopies::listed);
    let judged = Judged::read(git, repo, listed.as_deref());
    let fix_branches = |tips: Vec<BranchTip>, place: Place| {
        tips.into_iter().filter(|tip| names_a_fix_branch(&tip.name)).map(|tip| (judged.kept_for(place, &tip), tip)).collect::<Vec<_>>()
    };
    let local = fix_branches(branches_starting(git, repo, FIX_BRANCH), Place::Local);
    let copies = listed.clone().map(|listed| fix_branches(listed, Place::Origin));
    for (kept_for, tip) in local {
        let shown = format!("local {}", tip.name);
        match kept_for {
            Some(kept_for) => done.kept.push(KeptBranch { place: Place::Local, name: tip.name, kept_for }),
            None if delete_unheld_branch(git, repo, &tip) => done.deleted.push(shown),
            None => done.failed.push(shown),
        }
    }
    done.origin_unchecked = copies.is_none() && origin_url(git, repo).is_some();
    done.origin_gave_no_answer = done.origin_unchecked && origin_address(git, repo).is_some();
    done.never_pushed = copies.as_ref().is_some_and(Vec::is_empty) && !done.deleted.is_empty();
    for (kept_for, tip) in copies.into_iter().flatten() {
        let shown = format!("remote {}", tip.name);
        match kept_for {
            Some(kept_for) => done.kept.push(KeptBranch { place: Place::Origin, name: tip.name, kept_for }),
            None if origin.is_some_and(|origin| origin.deleted(&tip)) => done.deleted.push(shown),
            None => done.failed.push(shown),
        }
    }
    done
}

/// Say what keeps one of a GitHub repository's branches from being deleted, None when past its base it holds only saw's commits and GitHub's merges.
pub fn kept_on_github_for(fetch: Fetch<'_>, slug: &str, branches: &[BranchTip], tip: &BranchTip, token: Option<&str>) -> Option<KeptFor> {
    let said = |commit: &Value, role: &str, field: &str| commit.get("commit")?.get(role)?.get(field)?.as_text().map(str::to_string);
    let holds_the_operators = |commit: &Value| {
        let parents = commit.get("parents")?.as_list()?.iter().count();
        let (author, committer, committer_name) = (said(commit, "author", "email")?, said(commit, "committer", "email")?, said(commit, "committer", "name")?);
        Some(!is_not_the_operators(&CommitMakers { parents, author, committer, committer_name }))
    };
    let mut kept_for = KeptFor::HistoryUnread;
    let named = named_bases(branches, &tip.name);
    let default = std::iter::once_with(|| commit_of(branches, &default_branch(fetch, slug, token).filter(|name| !names_a_fix_branch(name))?)).flatten();
    for base in named.iter().cloned().chain(default.filter(|commit| !named.contains(commit))) {
        let commits = commits_past_on_github(fetch, slug, &base, &tip.commit, token);
        match commits.and_then(|commits| commits.iter().map(holds_the_operators).collect::<Option<Vec<bool>>>()) {
            None => {}
            Some(operators) if !operators.contains(&true) => return None,
            Some(_) => kept_for = KeptFor::OwnCommits { checked_out: false },
        }
    }
    Some(kept_for)
}

/// List the commits of the branches a fix branch may be named for, the likeliest first.
fn named_bases(branches: &[BranchTip], fix_branch: &str) -> Vec<String> {
    let named = |wanted: &str| {
        let bases = branches.iter().filter(|branch| !names_a_fix_branch(&branch.name) && fix_branch_for(&branch.name) == wanted);
        bases.map(|branch| branch.commit.clone()).collect::<Vec<_>>()
    };
    [named(fix_branch), without_its_number(fix_branch).map(named).unwrap_or_default()].concat()
}

fn commit_of(branches: &[BranchTip], name: &str) -> Option<String> {
    branches.iter().find(|branch| branch.name == name).map(|branch| branch.commit.clone())
}
