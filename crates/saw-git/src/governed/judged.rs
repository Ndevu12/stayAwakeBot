//! Reads what a replay's copy holds for judging it: the content the folder holds at some paths,
//! the commit HEAD moves to, and whether every entry of a commit's tree was judged.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::reproduce::Holding;
use super::{output_of, text_of};
use crate::calls::{LS_TREE_IN_A_COPY, REV_PARSE_HEAD_COMMIT_IN_A_COPY};
use crate::{Git, Request};

/// The mode git records a submodule link with.
pub const GITLINK: &str = "160000";

/// One content: its path, mode and blob id.
pub type Content = (Vec<u8>, String, String);

/// Read each path's (mode, blob id) the folder holds in its own files now, and in the tree saw last
/// let in, `""` for none.
pub fn folder_holds(git: &Git, holding: &Holding, paths: &[Vec<u8>], let_in_commit: &str) -> BTreeMap<Vec<u8>, BTreeSet<(String, String)>> {
    let mut holds: BTreeMap<Vec<u8>, BTreeSet<(String, String)>> = BTreeMap::new();
    let mut trees = Vec::new();
    if holding.location.writable {
        trees.push(holding.files_before.as_str());
    }
    if !let_in_commit.is_empty() {
        trees.push(let_in_commit);
    }
    for tree in trees {
        for (path, mode, _kind, oid) in listed(git, &holding.bare, tree, paths.to_vec()).unwrap_or_default() {
            holds.entry(path).or_default().insert((mode, oid));
        }
    }
    holds
}

/// Name the commit HEAD moves to in the copy, empty when the command leaves it at the base.
pub fn moved_to(git: &Git, holding: &Holding) -> String {
    let after = text_of(git, &Request::new(Some(&holding.bare), REV_PARSE_HEAD_COMMIT_IN_A_COPY.call()));
    if !after.is_empty() && after != holding.base { after } else { String::new() }
}

/// Tell whether every entry of a commit's tree was judged: each file judged now or let in before,
/// or held at the same path and mode in the tree saw last let in, and each submodule link held there.
pub fn judged_whole(git: &Git, bare: &Path, commit: &str, judged: &BTreeSet<Content>, let_in_commit: &str) -> bool {
    let files = |tree: &str| -> Option<BTreeSet<Content>> {
        let entries = listed(git, bare, tree, Vec::new())?;
        Some(entries.into_iter().filter(|(_, mode, kind, _)| kind == "blob" || mode == GITLINK).map(|(path, mode, _, oid)| (path, mode, oid)).collect())
    };
    let Some(wanted) = files(commit) else { return false };
    let before = if let_in_commit.is_empty() { Some(BTreeSet::new()) } else { files(let_in_commit) };
    let Some(before) = before else { return false };
    wanted.iter().all(|content| (content.1 != GITLINK && judged.contains(content)) || before.contains(content))
}

/// List a tree's entries in the copy below some paths, each as (path, mode, kind, id).
fn listed(git: &Git, bare: &Path, tree: &str, paths: Vec<Vec<u8>>) -> Option<Vec<(Vec<u8>, String, String, String)>> {
    let mut request = Request::new(Some(bare), LS_TREE_IN_A_COPY.with(&[tree]));
    request.paths = paths;
    let output = output_of(git, &request)?;
    let mut found = Vec::new();
    for record in output.split(|byte| *byte == 0) {
        let Some(tab) = record.iter().position(|byte| *byte == b'\t') else { continue };
        let parts: Vec<String> = record[..tab].split(|byte| *byte == b' ').map(|part| String::from_utf8_lossy(part).into_owned()).collect();
        if tab + 1 < record.len() && parts.len() == 3 {
            found.push((record[tab + 1..].to_vec(), parts[0].clone(), parts[1].clone(), parts[2].clone()));
        }
    }
    Some(found)
}
