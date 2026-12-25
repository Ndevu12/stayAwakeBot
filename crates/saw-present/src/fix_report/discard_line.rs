//! What a discard says it did to one repository's fix branches.

use saw_model::fix_branch::FIX_BRANCH;
use saw_model::fix_report::kept_branch::{KeptBranch, KeptFor, Place};
use saw_utils::shell_words::shell_quoted;

/// What `git fetch` is given to bring every branch, in a clone of one branch too.
const EVERY_BRANCH: &str = "'+refs/heads/*:refs/remotes/origin/*'";

/// What a discard of one repository's fix branches did: the branches it deleted, failed to delete and kept, and what it learned of the origin.
pub struct DiscardDone<'a> {
    /// The checkout's folder, empty for a repository on GitHub.
    pub folder: &'a str,
    pub deleted: &'a [String],
    pub failed: &'a [String],
    pub kept: &'a [KeptBranch],
    pub origin_unchecked: bool,
    pub never_pushed: bool,
}

/// Say what a discard did for the repository named.
pub fn discard_line(name: &str, done: &DiscardDone<'_>) -> String {
    let origin_note = if done.origin_unchecked { "; could not check origin for a copy" } else { "" };
    let kept = kept_too(done);
    if !done.failed.is_empty() {
        return format!("{name}: FAILED to delete {}{}{origin_note}{kept}", done.failed.join(", "), deleted_too(done.deleted));
    }
    if !done.deleted.is_empty() {
        let mut note = if done.deleted.iter().any(|branch| branch.starts_with("remote")) { " (PR auto-closed)".to_string() } else { String::new() };
        if done.never_pushed {
            note.push_str(if done.deleted.len() == 1 { " (it was never pushed)" } else { " (none was ever pushed)" });
        }
        return format!("{name}: discarded {}{note}{origin_note}{kept}", done.deleted.join(", "));
    }
    if !done.kept.is_empty() {
        return format!("{name}: nothing discarded{origin_note}{kept}");
    }
    if done.origin_unchecked {
        return format!("{name}: no local '{FIX_BRANCH}' branch; could not check origin for one");
    }
    format!("{name}: no '{FIX_BRANCH}' branch — nothing to discard")
}

/// Say that a local fix branch a checkout may have checked out was not deleted.
pub fn kept_branch_line(name: &str, done: &DiscardDone<'_>) -> String {
    format!("{name}: FAILED to delete {} — is it checked out?{}{}", done.failed.join(", "), deleted_too(done.deleted), kept_too(done))
}

/// Name each branch kept, with why and what to do.
fn kept_too(done: &DiscardDone<'_>) -> String {
    let git = format!("git -C {}", shell_quoted(done.folder));
    done.kept
        .iter()
        .map(|KeptBranch { place, name, kept_for }| {
            let shown = if *place == Place::Local { "local" } else { "remote" };
            let why = match (kept_for, place) {
                (KeptFor::OwnCommits { checked_out: true }, _) => format!("which holds commits saw did not make (to delete it, switch to another branch wherever it is checked out, then run `{git} branch -D {name}`)"),
                (KeptFor::OwnCommits { .. }, Place::Local) => format!("which holds commits saw did not make (to delete it, run `{git} branch -D {name}`)"),
                (KeptFor::OwnCommits { .. }, Place::Origin) => format!("which holds commits saw did not make (to delete it, run `{git} push origin --delete refs/heads/{name}`)"),
                (KeptFor::OwnCommits { .. }, Place::Github) => "which holds commits saw did not make (to delete it, use its page on GitHub)".to_string(),
                (KeptFor::BranchesNotFetched, _) => format!("which may hold commits saw did not make (to check, run `{git} fetch origin {EVERY_BRANCH}`, then this again)"),
                (KeptFor::HistoryCutShort { names_an_origin }, _) => {
                    let origin = if *names_an_origin { " origin" } else { "" };
                    format!("which may hold commits saw did not make (to check, run `{git} fetch --unshallow{origin}`, then this again)")
                }
                (KeptFor::HistoryUnread, Place::Github) => "because GitHub did not say who made its commits (to delete it, use its page on GitHub)".to_string(),
                (KeptFor::HistoryUnread, _) => format!("in a repository git finds a fault in (run `{git} fsck` to see it)"),
            };
            format!("; kept {shown} {name}, {why}")
        })
        .collect()
}

/// Say that a repository with no GitHub origin has no pull request to close.
pub fn no_pull_request_line(name: &str) -> String {
    format!("{name}: no GitHub origin — no PR to discard")
}

fn deleted_too(deleted: &[String]) -> String {
    if deleted.is_empty() { String::new() } else { format!("; deleted {}", deleted.join(", ")) }
}
