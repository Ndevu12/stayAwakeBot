//! Committing a snapshot to a local branch, leaving HEAD, the index and the files alone.

use std::collections::BTreeSet;

use saw_git::working_tree::left_out::LeftOut;
use saw_git::working_tree::saved_branch::{
    branch_exists, commit_tree, committer_identity, create_branch, tree_differences,
};

use super::Confirms;
use super::preserved::{BRANCH_PREFIX, MAX_SAVED_BYTES, MESSAGE, NO_IDENTITY, Preserved};
use super::snapshot::{Checkout, Snapshot, capture};
use super::staging::{drop_from_index, on_disk, stage};

type Paths = BTreeSet<Vec<u8>>;

/// Give a branch name no ref holds yet, stamped with the run's local time.
fn free_name(checkout: &Checkout<'_>, stamp: &str) -> String {
    let suffixes = std::iter::once(String::new()).chain((2..100).map(|n| format!("-{n}")));
    for suffix in suffixes {
        let name = format!("{BRANCH_PREFIX}{stamp}{suffix}");
        if !branch_exists(checkout.git, checkout.repo, &name) {
            return name;
        }
    }
    format!(
        "{BRANCH_PREFIX}{stamp}-{}",
        saw_platform::programs::process_id()
    )
}

/// Commit a snapshot to a local branch, each cleaned named path in its present form and every other named path left off, and give what was put aside.
pub fn branch(
    snapshot: &Snapshot<'_>,
    condemned: &[Vec<u8>],
    cleaned: &[Vec<u8>],
    unread: usize,
    confirms: Option<Confirms<'_>>,
    stamp: &str,
) -> Preserved {
    let unsaved = snapshot.unsaved.len();
    let stopped = |reason: &str, withheld: usize| Preserved {
        reason: reason.to_string(),
        blocked: true,
        withheld,
        unsaved,
        unread,
        ..Preserved::default()
    };
    if !snapshot.reason.is_empty() {
        return Preserved {
            reason: snapshot.reason.clone(),
            blocked: snapshot.blocked,
            unsaved,
            unread,
            ..Preserved::default()
        };
    }
    let (checkout, head) = (snapshot.checkout, snapshot.head.as_str());
    let Some(index) = snapshot.index() else {
        return stopped("the working tree could not be staged", 0);
    };
    let condemned: Paths = condemned.iter().cloned().collect();
    let rewritten: Paths = cleaned
        .iter()
        .filter(|path| condemned.contains(*path))
        .cloned()
        .collect();
    let rewritten_list: Vec<Vec<u8>> = rewritten.iter().cloned().collect();
    let (refused, held_back) = stage(
        &checkout,
        &index,
        head.len(),
        &rewritten_list,
        &LeftOut::new(),
        confirms,
        MAX_SAVED_BYTES,
    );
    let unstaged: Paths = refused.into_iter().chain(held_back).collect();
    let restaged: Paths = rewritten.difference(&unstaged).cloned().collect();
    let named: Paths = condemned.difference(&restaged).cloned().collect();
    let named_list: Vec<Vec<u8>> = named.iter().cloned().collect();
    let Some(dropped) = drop_from_index(&index, head.len(), &named_list) else {
        return stopped("a path the scan named could not be kept out", 0);
    };
    let withheld: Paths = snapshot.withheld.iter().cloned().collect();
    let dropped = dropped + withheld.difference(&named).count();
    let nothing = Preserved {
        withheld: dropped,
        unsaved,
        unread,
        ..Preserved::default()
    };
    if !snapshot.staged.iter().any(|path| !named.contains(path)) {
        return nothing;
    }
    let Some(tree) = index.write_tree() else {
        return stopped("the working tree could not be written", dropped);
    };
    let staged: Paths = snapshot.staged.iter().cloned().collect();
    let differences = tree_differences(checkout.git, checkout.repo, head, &tree);
    let theirs: Paths = differences
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .map(<[u8]>::to_vec)
        .filter(|path| {
            !named.contains(path) && !(rewritten.contains(path) && !staged.contains(path))
        })
        .collect();
    if theirs.is_empty() {
        return nothing;
    }
    let Some((name, email)) = committer_identity(checkout.git, checkout.repo) else {
        return stopped(NO_IDENTITY, dropped);
    };
    let commit = match commit_tree(
        checkout.git,
        checkout.repo,
        &tree,
        head,
        MESSAGE,
        (&name, &email),
    ) {
        Ok(commit) => commit,
        Err(why) => {
            return stopped(
                &format!("the branch could not be committed ({why})"),
                dropped,
            );
        }
    };
    let branch = free_name(&checkout, stamp);
    if !create_branch(checkout.git, checkout.repo, &branch, &commit) {
        return stopped("the branch could not be created", dropped);
    }
    Preserved {
        branch,
        files: theirs.len(),
        withheld: dropped,
        unsaved,
        unread,
        ..Preserved::default()
    }
}

/// The paths a run names to `preserve`: the scan's, those it removed, those it cleaned in place and those the scan does not read.
#[derive(Debug, Clone, Default)]
pub struct Named {
    pub condemned: Vec<Vec<u8>>,
    pub removed: Vec<Vec<u8>>,
    pub cleaned: Vec<Vec<u8>>,
    pub unread: Vec<Vec<u8>>,
}

/// Put the working tree on a local branch of its own, leaving the repository unchanged and reading no removed, unread or confirming file into git.
pub fn preserve(
    checkout: Checkout<'_>,
    remembered: Option<&[Vec<u8>]>,
    named: &Named,
    confirms: Option<Confirms<'_>>,
    limit: u64,
    stamp: &str,
) -> std::io::Result<Preserved> {
    let condemned: Paths = named.condemned.iter().cloned().collect();
    let left_off: Paths = named
        .unread
        .iter()
        .filter(|path| !condemned.contains(*path))
        .cloned()
        .collect();
    let skip: Vec<Vec<u8>> = named
        .removed
        .iter()
        .cloned()
        .chain(left_off.iter().cloned())
        .collect();
    let mut snapshot = capture(checkout, remembered, &skip, confirms, limit)?;
    let mut done = branch(
        &snapshot,
        &named.condemned,
        &named.cleaned,
        left_off.len(),
        confirms,
        stamp,
    );
    done.unsaved_staged = snapshot.unsaved.iter().filter(|path| !on_disk(checkout.repo, path)).count();
    snapshot.release();
    Ok(done)
}
