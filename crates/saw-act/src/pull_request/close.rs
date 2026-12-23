//! Closes the open pull requests that a repository's fix branches head.

use saw_model::fix_branch::{FIX_BRANCH, is_fix_branch};
use saw_platform::network::Fetch;
use saw_platform::network::github::pulls::{close_pull, open_pulls};

use super::rolling::{number_in, reported};

/// Close every open pull request headed by a fix branch among the branches listed, none when they could not be listed. Gives the line that says what it did.
pub fn close_fix_pull_requests(fetch: Fetch<'_>, slug: &str, heads: Option<&[String]>, token: Option<&str>) -> String {
    let (owner, name) = slug.split_once('/').unwrap_or((slug, ""));
    let Some(heads) = heads else { return format!("{slug}: FAILED to list remote branches") };
    let (mut closed, mut saw_open) = (Vec::new(), false);
    for head in heads.iter().filter(|head| is_fix_branch(head)) {
        let listed = reported(open_pulls(fetch, owner, name, owner, head, token)).ok();
        let open: Vec<_> = listed.as_ref().and_then(|list| list.as_list()).map(|items| items.iter().collect()).unwrap_or_default();
        saw_open |= !open.is_empty();
        for pull in open {
            let number = number_in(&pull, "number").unwrap_or_default();
            if reported(close_pull(fetch, owner, name, number, token)).is_ok_and(|answer| answer.is_truthy()) {
                closed.push(format!("#{number}"));
            }
        }
    }
    if !closed.is_empty() {
        return format!("{slug}: closed PR {}", closed.join(", "));
    }
    if saw_open {
        return format!("{slug}: failed to close PR (network/SSL or token scope)");
    }
    format!("{slug}: no open '{FIX_BRANCH}' PR")
}
