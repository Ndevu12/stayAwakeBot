//! Carries what a command left in progress into the open folder: the checked files, the index
//! entries including conflicted ones, and the operation's state.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;

use crate::calls::CAT_FILE_OBJECT_TYPES;
use crate::governed::{fed, output_of, small_utf8_text};
use crate::transfer::{Carry, adopt_objects, missing_objects};
use crate::working_tree::changes_in_the_way::changes_in_the_way;
use crate::working_tree::prepared_move::PreparedMove;
use crate::working_tree::uncommitted::uncommitted_paths;
use crate::working_tree::head_commit;
use crate::repository_queries::RepositoryQueries;
use crate::Git;

use super::place::place;
use super::read::read;
use super::restore::{git_dir_of, write_head};
use super::state_files::{branch_named, commits_named, trees_named};
use super::{Arrived, REBASE};

pub const WRITE_LEFT_PART_WAY: &str = "the update could not be written into the open folder, and the folder may have changed; check it with git status";
const NOT_WRITTEN: &str = "the update could not be written into the open folder";
const NOT_COPIED: &str = "the update could not be copied into the open folder";
const CHANGED_SINCE: &str = "the open folder changed while the update was checked";
const UNCOMMITTED_UNREAD: &str = "the folder was not changed: its uncommitted work could not be read";
const HEAD_UNREAD: &str = "the folder was not changed: its HEAD could not be read";
const IN_THE_WAY: &str = "uncommitted work would be overwritten, so the folder was not changed";

/// Carry what a command left in progress into the open folder from the holding repository, or give
/// the sentence saying why not, naming a folder that may have changed.
pub fn carry_in(git: &Git, scratch: &Scratch, repo: &Path, bare: &Path, arrived: &Arrived) -> Result<(), String> {
    let stopped = match read(git, scratch, &arrived.root, bare, &arrived.base) {
        Ok(stopped) if Some(&stopped) == arrived.stopped.as_ref() => stopped,
        _ => return Err("the holding directory no longer holds the checked update. Run the command again".into()),
    };
    if head_commit(&RepositoryQueries::new(git, None, repo)).unwrap_or_default() != arrived.base {
        return Err(CHANGED_SINCE.into());
    }
    let Some(git_dir) = git_dir_of(git, repo) else { return Err("the open folder is not a git checkout".into()) };
    let Some(head) = small_utf8_text(&git_dir.join("HEAD")) else { return Err(HEAD_UNREAD.into()) };
    let on = head.trim().strip_prefix("ref: ").map_or("detached HEAD", str::trim);
    if stopped.operation == REBASE && branch_named(&stopped.files).as_deref() != Some(on) {
        return Err(CHANGED_SINCE.into());
    }
    let trees = trees_named(&stopped.files);
    let tips: Vec<String> = [&stopped.incoming, &stopped.landed, &stopped.head].into_iter().cloned().chain(trees.iter().cloned()).filter(|tip| !tip.is_empty()).collect();
    let carry = Carry { into: repo, from: bare, tips: &tips, staged: &[], known: std::slice::from_ref(&arrived.base) };
    adopt_objects(git, scratch, &carry).map_err(|why| format!("{NOT_COPIED}: {why}"))?;
    let mut commits = commits_named(&stopped.files);
    commits.insert(stopped.head.clone());
    if !(every_object_is(git, repo, &commits, "commit") && every_object_is(git, repo, &trees, "tree")) {
        return Err(NOT_COPIED.into());
    }
    let stages = stopped.entries_by_path();
    let staged: Vec<String> = stages.values().flatten().map(|(_, oid, _)| String::from_utf8_lossy(oid).into_owned()).collect();
    if missing_objects(git, repo, &staged) != Some(Vec::new()) {
        return Err(NOT_COPIED.into());
    }
    let place_for = |purpose: &str| scratch.new_dir(purpose, None).ok().map(|folder| folder.join("repo.git"));
    let way = place_for("a repository to compare files in").and_then(|at| changes_in_the_way(git, repo, &stopped.landed, &at));
    let before = place_for("a repository to compare files in").and_then(|at| uncommitted_paths(git, repo, &at));
    let (Some(way), Some(before)) = (way, before) else { return Err(UNCOMMITTED_UNREAD.into()) };
    if !way.blocking.is_empty() || !way.carryable.is_empty() || before.iter().any(|path| stages.contains_key(path)) {
        return Err(IN_THE_WAY.into());
    }
    let mut prepared = PreparedMove::new(git, scratch, repo, &git_dir, &arrived.base, &stopped.landed);
    prepared.conflict_stages = stages;
    if !prepared.prepare() {
        return Err(NOT_WRITTEN.into());
    }
    let Some(placed) = place(&git_dir, &stopped.files) else { return Err(NOT_WRITTEN.into()) };
    let expected: BTreeMap<Vec<u8>, String> = arrived.written.iter().cloned().collect();
    if prepared.apply(Some(&expected)) && (stopped.operation != REBASE || write_head(&git_dir, &stopped.head)) {
        return Ok(());
    }
    if placed.take_back() && prepared.undo(&before) {
        return Err(NOT_WRITTEN.into());
    }
    Err(WRITE_LEFT_PART_WAY.into())
}

/// Tell whether each id names an object of one kind the open folder holds.
fn every_object_is(git: &Git, repo: &Path, ids: &BTreeSet<String>, kind: &str) -> bool {
    if ids.is_empty() {
        return true;
    }
    let feed: Vec<u8> = ids.iter().flat_map(|id| format!("{id}\n").into_bytes()).collect();
    let Some(listed) = output_of(git, &fed(repo, CAT_FILE_OBJECT_TYPES.call(), feed)) else { return false };
    let lines: Vec<String> = String::from_utf8_lossy(&listed).lines().map(String::from).collect();
    lines.len() == ids.len() && lines.iter().all(|line| line.ends_with(&format!(" {kind}")))
}
