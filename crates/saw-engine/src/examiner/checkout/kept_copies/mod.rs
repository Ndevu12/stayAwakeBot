//! Finds the copies an older `saw fix` kept in a repository, told apart by what the repository's
//! own history proves.

mod held;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;

use saw_git::blob_copies::{committed_versions, folds_case, head_paths, index_paths, object_format, top_level, versions_at_head};
use saw_git::repository_queries::RepositoryQueries;
use saw_platform::files::{entry_id, path_of_text};
use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::git_paths::composed_path;

pub use crate::judge::KeptCopy;

use super::ROLLBACK_FOLDER;
use held::{Held, on_disk};

/// Find the copies an older `saw fix` kept in a checkout, or in a copy read at a revision, that the
/// repository's history proves. None for a question git could not answer.
pub fn proven(queries: &RepositoryQueries<'_>, root: &Path) -> Option<Vec<KeptCopy>> {
    let held = held::held(root);
    if held.is_empty() {
        return Some(Vec::new());
    }
    if queries.revision().is_none() && !is_the_working_tree(queries, root)? {
        return Some(Vec::new());
    }
    let in_index = index_paths(queries);
    let in_head = head_paths(queries);
    let format = object_format(queries);
    let (Some(in_index), Some(in_head), Some(_)) = (in_index, in_head, format) else { return None };
    let folds = folds_case(queries);
    let names: BTreeSet<SurrogateText> = in_index.into_iter().chain(in_head).collect();
    let tracked: HashSet<SurrogateText> = names.iter().map(|name| composed(name, folds)).collect();
    let entries: HashSet<(u64, u64)> = names.iter().filter_map(|name| entry_id(&root.join(path_of_text(name)?))).collect();
    let held: Vec<Held> = held
        .into_iter()
        .filter(|copy| !under_any(&composed(&copy.path, folds), &tracked))
        .filter(|copy| entry_id(&root.join(&copy.exact)).is_some_and(|entry| !entries.contains(&entry)))
        .collect();
    let ids = queries.blob_ids(&held.iter().map(|copy| copy.data.as_slice()).collect::<Vec<_>>())?;
    let copies: BTreeMap<&SurrogateText, (SurrogateText, String, &[u8])> =
        held.iter().zip(ids).map(|(copy, id)| (&copy.path, (original_of(&copy.path), id, copy.data.as_slice()))).collect();
    let committed = committed_versions(queries, &originals(copies.values()))?;
    let copies: BTreeMap<&SurrogateText, (SurrogateText, String, &[u8])> =
        copies.into_iter().filter(|(_, (original, id, _))| committed.contains(&(original.clone(), id.clone()))).collect();
    if copies.is_empty() {
        return Some(Vec::new());
    }
    let at_head = versions_at_head(queries, &originals(copies.values()))?;
    Some(
        copies
            .into_iter()
            .map(|(path, (original, id, data))| KeptCopy {
                path: path.clone(),
                fix_committed: at_head.get(&original) != Some(&id) && path_of_text(&original).and_then(|original| on_disk(&root.join(original))).as_deref() != Some(data),
            })
            .collect(),
    )
}

/// Tell whether a folder is the top of the repository's working tree, None for a question git
/// could not answer.
fn is_the_working_tree(queries: &RepositoryQueries<'_>, root: &Path) -> Option<bool> {
    let top = top_level(queries)?;
    let end = top.iter().rposition(|byte| *byte != b'\n').map_or(0, |last| last + 1);
    Some(path_of_text(&decoded(&top[..end])).is_some_and(|top| resolved(&top) == resolved(root)))
}

/// Name the file a kept copy is a copy of: the copy's path after the rollback folder.
fn original_of(copy: &SurrogateText) -> SurrogateText {
    let skipped = ROLLBACK_FOLDER.chars().count() + 1;
    SurrogateText::from_code_points(copy.view().points().skip(skipped).collect())
}

/// Give the key under which two spellings of one path meet, each lone surrogate kept.
fn composed(path: &SurrogateText, folds: bool) -> SurrogateText {
    path.view().map_runs(|run| composed_path(run, folds))
}

/// Tell whether git tracks a path or a folder above it. Takes the path's key and the tracked keys.
/// Returns the answer.
fn under_any(key: &SurrogateText, tracked: &HashSet<SurrogateText>) -> bool {
    let points = key.code_points();
    let mut end = points.len();
    loop {
        if tracked.contains(&SurrogateText::from_code_points(points[..end].to_vec())) {
            return true;
        }
        match points[..end].iter().rposition(|point| *point == u32::from('/')) {
            Some(slash) => end = slash,
            None => return false,
        }
    }
}

/// Resolve a path. Takes the path. Returns the resolved path, or the path itself for one that
/// cannot be resolved.
fn resolved(path: &Path) -> std::path::PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// List the files copies were kept of, once each, in order. Takes the copies. Returns the paths.
fn originals<'a>(copies: impl Iterator<Item = &'a (SurrogateText, String, &'a [u8])>) -> Vec<SurrogateText> {
    copies.map(|(original, _, _)| original.clone()).collect::<BTreeSet<_>>().into_iter().collect()
}
