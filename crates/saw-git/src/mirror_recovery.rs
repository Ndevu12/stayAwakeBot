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

/// Pins each commit no `refs/recovered/` ref names yet, as `refs/recovered/<id>` or the first such
/// name free beside the mirror's own refs, in one ref update.
pub fn pin_recovered(runner: &dyn GitRunner, mirror: &Path, commits: &[String]) -> Result<(), GitError> {
    if commits.is_empty() {
        return Ok(());
    }
    let listed = output(runner, Request::new(Some(mirror), FOR_EACH_REF_NAMES_AND_IDS_UNDER.with(&[RECOVERED_REFS])))?;
    let held: Vec<(String, String)> = listed.lines().filter_map(|line| line.split_once(' ')).map(|(name, id)| (name.to_string(), id.trim().to_string())).collect();
    let mut taken: BTreeSet<String> = held.iter().map(|(name, _)| name.clone()).collect();
    let mut fed = String::new();
    for id in commits.iter().filter(|id| !held.iter().any(|(_, pinned)| pinned == *id)) {
        let name = free_name(&taken, id);
        fed.push_str(&format!("create {name} {id}\n"));
        taken.insert(name);
    }
    if fed.is_empty() {
        return Ok(());
    }
    output(runner, Request { stdin: Some(fed.into_bytes()), ..Request::new(Some(mirror), UPDATE_REFS.with(&[])) }).map(drop)
}

/// Give `refs/recovered/<id>`, or it with the first number that makes it clash with no taken ref.
fn free_name(taken: &BTreeSet<String>, id: &str) -> String {
    let clashes = |name: &str| taken.iter().any(|held| held == name || held.starts_with(&format!("{name}/")) || name.starts_with(&format!("{held}/")));
    (0..).map(|number| if number == 0 { format!("{RECOVERED_REFS}{id}") } else { format!("{RECOVERED_REFS}{id}-{number}") }).find(|name| !clashes(name)).unwrap_or_default()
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
