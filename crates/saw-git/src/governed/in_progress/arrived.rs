//! Describes what a command left in progress in the holding copy brings: what to carry into the
//! open folder, or an update to check that stays out of it.

use std::path::{Path, PathBuf};

use saw_platform::sandbox::scratch::Scratch;

use crate::Git;
use crate::Request;
use crate::calls::REV_PARSE_QUIETLY_IN_A_COPY;
use crate::governed::{small_text, text_of};

use super::read::{read, stage_versions};
use super::versions::{Version, files_brought, incoming_commits, operation_in, sequence_left, versions_brought};
use super::Stopped;

pub const IN_PROGRESS: &str = "in-progress";
pub const UNCARRIED: &str = "uncarried-in-progress";
pub const CONFLICT_VERSIONS_UNREAD: &str = "the versions of conflicted files the update leaves could not be read";
const NOT_LISTED: &str = "the files the update brings could not be listed";

/// What a command produced outside the open folder: what it leaves in progress, the files it
/// brings and their other versions, and for a stop left out, why and the command that brings it in.
#[derive(Debug, Clone, Default)]
pub struct Arrived {
    pub root: PathBuf,
    pub paths: Vec<Vec<u8>>,
    pub mode: String,
    pub commit: String,
    pub base: String,
    pub head: String,
    pub written: Vec<(Vec<u8>, String)>,
    pub versions: Vec<Version>,
    pub stopped: Option<Stopped>,
    pub bring_in: Vec<String>,
    pub finished: bool,
    pub left_out: String,
}

impl Arrived {
    /// Name the commit or tree the folder holds once the update is in.
    pub fn files_at(&self) -> &str {
        self.stopped.as_ref().map_or(self.commit.as_str(), |stopped| stopped.landed.as_str())
    }
}

/// Describe what a command left in progress in the holding copy brings, given its work tree, its
/// git directory, the open folder's commit, the command's kind and whether git finished it.
pub fn arrived_in_progress(git: &Git, scratch: &Scratch, work: &Path, holding: &Path, base: &str, kind: &str, finished: bool) -> Result<Arrived, String> {
    let staged = stage_versions(git, scratch, work).ok_or(CONFLICT_VERSIONS_UNREAD)?;
    let stopped = match read(git, scratch, work, holding, base) {
        Ok(stopped) => stopped,
        Err(why) => return arrived_uncarried(git, work, holding, base, kind, why, staged),
    };
    let names = files_brought(git, work, base, &stopped.landed).map(|changed| {
        let mut names: Vec<Vec<u8>> = Vec::new();
        for path in changed.into_iter().chain(stopped.conflicts().into_iter().map(String::into_bytes)) {
            if !names.contains(&path) {
                names.push(path);
            }
        }
        names
    });
    let incoming: Vec<String> = [stopped.incoming.clone()].into_iter().filter(|incoming| !incoming.is_empty()).collect();
    let mut versions = versions_brought(git, work, base, &stopped.operation, &incoming, &stopped.head, &stopped.picks);
    let merged = stopped.merged_tree();
    if versions.is_some() && !merged.is_empty() && merged != stopped.landed {
        versions = files_brought(git, work, base, &merged).and_then(|merged_names| versions.map(|mut versions| {
            versions.push((merged.clone(), merged_names));
            versions
        }));
    }
    let (Some(paths), Some(mut versions)) = (names, versions) else { return Err(NOT_LISTED.into()) };
    versions.extend(staged);
    let commit = if stopped.incoming.is_empty() { stopped.landed.clone() } else { stopped.incoming.clone() };
    Ok(Arrived { root: work.to_path_buf(), paths, mode: IN_PROGRESS.into(), commit, base: base.into(), head: head_text(holding), versions, stopped: Some(stopped), finished, ..Arrived::default() })
}

/// Describe a stop that cannot be carried into the folder: an update to check that stays out of
/// it, or the reason it stays out when nothing it brings can be read.
fn arrived_uncarried(git: &Git, work: &Path, holding: &Path, base: &str, kind: &str, why: &str, staged: Vec<Version>) -> Result<Arrived, String> {
    let (operation, incoming) = incoming_commits(holding);
    let sequence = sequence_left(git, work, holding);
    let head = text_of(git, &Request::new(Some(work), REV_PARSE_QUIETLY_IN_A_COPY.with(&["HEAD"])));
    let Some((sequenced, left)) = sequence.filter(|_| !head.is_empty()) else { return Err(why.into()) };
    if incoming.is_empty() && left.is_empty() && staged.is_empty() {
        return Err(why.into());
    }
    let operation = if operation.is_empty() { sequenced } else { operation };
    let Some(mut versions) = versions_brought(git, work, base, operation, &incoming, &head, &left) else { return Err(why.into()) };
    versions.extend(staged);
    let bring_in = if kind == "pull" && !incoming.is_empty() { vec![operation_in(holding).to_string(), incoming[0].clone()] } else { Vec::new() };
    let commit = incoming.first().cloned().unwrap_or(head);
    Ok(Arrived { root: work.to_path_buf(), mode: UNCARRIED.into(), commit, base: base.into(), head: head_text(holding), versions, bring_in, left_out: why.into(), ..Arrived::default() })
}

/// Read what a git directory's HEAD file holds, trimmed.
pub(super) fn head_text(git_dir: &Path) -> String {
    small_text(&git_dir.join("HEAD")).trim().to_string()
}
