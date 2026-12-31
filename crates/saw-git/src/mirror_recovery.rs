//! Asks a mirror saw made which commits it holds and which its branches and pull-request refs reach,
//! pins the rest under `refs/recovered/`, and bundles every ref.

use std::collections::BTreeSet;
use std::path::Path;

use saw_platform::programs::Finished;
use saw_utils::program_text::decoded_text;

use crate::branch_deletion::BranchTip;
use crate::calls::{BUNDLE_CREATE_EVERY_REF, CAT_FILE_BATCH_CHECK, FOR_EACH_REF_NAMES, FOR_EACH_REF_NAMES_AND_IDS_UNDER, REV_LIST_BRANCHES_AND_PULL_REFS, UPDATE_REFS};
use crate::remote::GitRunner;
use crate::{Call, GitError, Request};

/// Where a commit no branch or pull-request ref reaches is pinned.
pub const RECOVERED_REFS: &str = "refs/recovered/";
const BRANCHES: &str = "refs/heads/";

/// Gives the commits among the ids that the mirror holds.
pub fn commits_held(runner: &dyn GitRunner, mirror: &Path, ids: &[String]) -> Result<BTreeSet<String>, GitError> {
    if ids.is_empty() {
        return Ok(BTreeSet::new());
    }
    let fed = ids.iter().map(|id| format!("{id}\n")).collect::<String>().into_bytes();
    let listed = output(runner, Request { stdin: Some(fed), ..Request::new(Some(mirror), CAT_FILE_BATCH_CHECK.with(&[])) })?;
    let commit = |line: &str| match line.split(' ').collect::<Vec<_>>()[..] {
        [id, "commit", _] => Some(id.to_string()),
        _ => None,
    };
    Ok(listed.lines().filter_map(commit).collect())
}

/// Gives every commit a branch or a pull-request ref of the mirror reaches.
pub fn reached_by_branches_and_pull_refs(runner: &dyn GitRunner, mirror: &Path) -> Result<BTreeSet<String>, GitError> {
    let listed = output(runner, Request::new(Some(mirror), REV_LIST_BRANCHES_AND_PULL_REFS.with(&[])))?;
    Ok(listed.split_whitespace().map(String::from).collect())
}

/// Pins each commit as `refs/recovered/<id>` in one ref update.
pub fn pin_recovered(runner: &dyn GitRunner, mirror: &Path, commits: &[String]) -> Result<(), GitError> {
    if commits.is_empty() {
        return Ok(());
    }
    let fed = commits.iter().map(|id| format!("create {RECOVERED_REFS}{id} {id}\n")).collect::<String>().into_bytes();
    output(runner, Request { stdin: Some(fed), ..Request::new(Some(mirror), UPDATE_REFS.with(&[])) }).map(drop)
}

/// Gives the mirror's branches with their commits, sorted by name.
pub fn branches_held(runner: &dyn GitRunner, mirror: &Path) -> Result<Vec<BranchTip>, GitError> {
    let listed = output(runner, Request::new(Some(mirror), FOR_EACH_REF_NAMES_AND_IDS_UNDER.with(&[BRANCHES])))?;
    let tip = |line: &str| {
        let (name, commit) = line.split_once(' ')?;
        Some(BranchTip { name: name.strip_prefix(BRANCHES)?.to_string(), commit: commit.trim().to_string() })
    };
    let mut tips: Vec<BranchTip> = listed.lines().filter_map(tip).collect();
    tips.sort_by(|one, other| one.name.cmp(&other.name));
    Ok(tips)
}

/// Tells whether the mirror holds any ref at all.
pub fn holds_a_ref(runner: &dyn GitRunner, mirror: &Path) -> Result<bool, GitError> {
    Ok(!output(runner, Request::new(Some(mirror), FOR_EACH_REF_NAMES.with(&[])))?.trim().is_empty())
}

/// Writes every ref of the mirror and the objects they reach to a bundle file at a whole path.
pub fn bundle_every_ref(runner: &dyn GitRunner, mirror: &Path, bundle: &Path) -> Result<(), GitError> {
    let call: Call = BUNDLE_CREATE_EVERY_REF.with_bytes(&[bundle.as_os_str().as_encoded_bytes()]);
    output(runner, Request::new(Some(mirror), call)).map(drop)
}

/// Runs one request that must succeed, giving what it printed.
fn output(runner: &dyn GitRunner, request: Request<'_>) -> Result<String, GitError> {
    let done: Finished = runner.run(&request)?;
    if done.succeeded() { Ok(decoded_text(&done.stdout)) } else { Err(GitError::Failed(done)) }
}
