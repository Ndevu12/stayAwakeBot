//! Closes the open pull requests that a repository's fix branches head.

use saw_model::fix_branch::{FIX_BRANCH, is_fix_branch};
use saw_model::fix_report::discarded::DiscardOutcome;
use saw_platform::network::Fetch;
use saw_platform::network::github::pulls::{close_pull, open_pulls};

use super::rolling::{number_in, reported};

const WHY_NOT_CLOSED: &str = "(network/SSL or token scope)";

/// Close every open pull request headed by a fix branch among the branches listed, none when they could not be listed, and say what became of them.
pub fn close_fix_pull_requests(fetch: Fetch<'_>, slug: &str, heads: Option<&[String]>, token: Option<&str>) -> DiscardOutcome {
    let (owner, name) = slug.split_once('/').unwrap_or((slug, ""));
    let Some(heads) = heads else { return DiscardOutcome::unfinished(format!("{slug}: FAILED to list remote branches")) };
    let (mut closed, mut still_open, mut unlisted) = (Vec::new(), Vec::new(), Vec::new());
    for head in heads.iter().filter(|head| is_fix_branch(head)) {
        let listed = reported(open_pulls(fetch, owner, name, owner, head, token)).ok();
        let Some(open) = listed.as_ref().and_then(|list| list.as_list()) else {
            unlisted.push(head.as_str());
            continue;
        };
        for pull in open.iter() {
            let number = number_in(&pull, "number").unwrap_or_default();
            let done = reported(close_pull(fetch, owner, name, number, token)).is_ok_and(|answer| answer.is_truthy());
            if done { &mut closed } else { &mut still_open }.push(format!("#{number}"));
        }
    }
    let mut said = Vec::new();
    if !closed.is_empty() {
        said.push(format!("closed PR {}", closed.join(", ")));
    }
    if !still_open.is_empty() {
        said.push(if closed.is_empty() { format!("failed to close PR {WHY_NOT_CLOSED}") } else { format!("failed to close {} {WHY_NOT_CLOSED}", still_open.join(", ")) });
    }
    if !unlisted.is_empty() {
        said.push(format!("could not check for an open PR of {}; check your connection and sign-in, then run this again", unlisted.join(", ")));
    }
    if said.is_empty() {
        said.push(format!("no open '{FIX_BRANCH}' PR"));
    }
    DiscardOutcome { line: format!("{slug}: {}", said.join("; ")), complete: still_open.is_empty() && unlisted.is_empty() }
}
