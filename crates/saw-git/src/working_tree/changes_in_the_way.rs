//! Finds the uncommitted changes in a checkout that a move to another commit would overwrite.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::conversion::{Borrowed, NO_FILTER, content_matches, conversion_settings, converted_as_in};
use super::listings::{Listing, entries};
use super::uncommitted::uncommitted_paths;
use super::write_files::landing_entries;
use super::head_commit;
use crate::calls::{CONFIG_FILE_MODE, LS_FILES_STAGE, REV_PARSE_OPERATION_PATHS};
use crate::governed::{output_of, text_of};
use saw_platform::files::presence::anything_at;
use crate::repository_queries::RepositoryQueries;
use crate::{Git, Request};
use saw_platform::files::{passes_through_a_link, path_of_bytes};

const SUBMODULE: &[u8] = b"160000";
const OPERATIONS: [&str; 5] = ["MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply"];

/// The uncommitted changes on the paths a move rewrites: those it can leave on disk, those that
/// already hold what the target records, and those no move can keep.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ChangesInTheWay {
    pub carryable: Vec<Vec<u8>>,
    pub already: Vec<Vec<u8>>,
    pub blocking: Vec<Vec<u8>>,
}

/// Name the git operations a checkout is in the middle of, None when git could not say where it
/// keeps them.
pub fn operations_in_progress(git: &Git, worktree: &Path) -> Option<Vec<String>> {
    let listed = text_of(git, &Request::new(Some(worktree), REV_PARSE_OPERATION_PATHS.call()));
    let places: Vec<&str> = listed.lines().collect();
    if places.len() != OPERATIONS.len() {
        return None;
    }
    let found = OPERATIONS.iter().zip(places).filter(|(_, at)| {
        let path = PathBuf::from(at);
        anything_at(&if path.is_absolute() { path } else { worktree.join(path) })
    });
    Some(found.map(|(name, _)| name.to_string()).collect())
}

/// Find the uncommitted changes a move to `commit` would overwrite, making repositories under
/// `place`. None when the checkout cannot be read.
pub fn changes_in_the_way(git: &Git, worktree: &Path, commit: &str, place: &Path) -> Option<ChangesInTheWay> {
    let operations = operations_in_progress(git, worktree);
    let changed = uncommitted_paths(git, worktree, &place.join("uncommitted"));
    let (Some(operations), Some(changed)) = (operations, changed) else { return None };
    let committed = match head_commit(&RepositoryQueries::new(git, None, worktree)) {
        Some(head) => landing_entries(git, worktree, &head)?,
        None => Default::default(),
    };
    let target = landing_entries(git, worktree, commit)?;
    let indexed = entries(&output_of(git, &Request::new(Some(worktree), LS_FILES_STAGE.call()))?, Listing::Index)?;
    let recorded = |side: &std::collections::BTreeMap<Vec<u8>, super::listings::Entry>, rel: &Vec<u8>| side.get(rel).map(|(mode, id, _)| (mode.clone(), id.clone()));
    let rewritten: BTreeSet<Vec<u8>> = committed.keys().chain(target.keys()).filter(|rel| recorded(&committed, rel) != recorded(&target, rel)).cloned().collect();
    let mut blocking: BTreeSet<Vec<u8>> = indexed.iter().filter(|(_, (_, _, stage))| stage.as_slice() != b"0").map(|(rel, _)| rel.clone()).collect();
    blocking.extend(rewritten.iter().filter(|rel| path_of_bytes(rel).is_none_or(|relative| passes_through_a_link(worktree, &relative))).cloned());
    blocking.extend(operations.into_iter().map(String::into_bytes));
    let (mut carryable, mut already, mut present) = (Vec::new(), Vec::new(), Vec::new());
    for rel in changed {
        if blocking.contains(&rel) || !rewritten.contains(&rel) {
            continue;
        }
        let staged = indexed.get(&rel).map(|(mode, id, _)| (mode.clone(), id.clone()));
        if staged.is_some() && staged != recorded(&committed, &rel) && staged != recorded(&target, &rel) {
            carryable.push(rel);
        } else if !target.contains_key(&rel) {
            if path_of_bytes(&rel).is_some_and(|relative| anything_at(&worktree.join(relative))) { carryable.push(rel) } else { already.push(rel) }
        } else if target[&rel].0 == SUBMODULE {
            blocking.insert(rel);
        } else {
            present.push(rel);
        }
    }
    if !present.is_empty() {
        let executable_bit_counts = text_of(git, &Request::new(Some(worktree), CONFIG_FILE_MODE.call())) != "false";
        let settings = conversion_settings(git, worktree);
        let borrowed = Borrowed::over(git, worktree, &place.join("borrowed"))?;
        let paths: Vec<&Vec<u8>> = present.iter().collect();
        if !converted_as_in(git, worktree, &borrowed, &paths, &settings) {
            carryable.extend(present);
        } else {
            let unfiltered = borrowed.attributes_then(NO_FILTER);
            for rel in present {
                let (mode, id, _) = &target[&rel];
                let matches = unfiltered && content_matches(&borrowed, worktree, (&rel, mode, id), executable_bit_counts, &settings);
                if matches { already.push(rel) } else { carryable.push(rel) }
            }
        }
    }
    carryable.sort();
    already.sort();
    Some(ChangesInTheWay { carryable, already, blocking: blocking.into_iter().collect() })
}
