//! Finds the copies an older `saw fix` kept in a repository, told apart by what the repository's
//! own history proves.

mod held;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;

use saw_git::blob_copies::{committed_versions, folds_case, head_paths, index_paths, object_format, top_level, versions_at_head};
use saw_git::repository_queries::RepositoryQueries;
use saw_platform::files::entry_id;
use saw_utils::git_paths::composed_path;

use crate::judge::KeptCopy;

use super::ROLLBACK_FOLDER;
use held::{Held, on_disk};

/// Find the copies an older `saw fix` kept that the repository's history proves. Takes the queries
/// and the repository. Returns them, or None for a question git could not answer.
pub(super) fn proven(queries: &RepositoryQueries<'_>, root: &Path) -> Option<Vec<KeptCopy>> {
    let held = held::held(root);
    if held.is_empty() {
        return Some(Vec::new());
    }
    let top = top_level(queries)?;
    let end = top.iter().rposition(|byte| *byte != b'\n').map_or(0, |last| last + 1);
    let top = String::from_utf8_lossy(&top[..end]);
    if resolved(Path::new(top.as_ref())) != resolved(root) {
        return Some(Vec::new());
    }
    let in_index = index_paths(queries);
    let in_head = head_paths(queries);
    let format = object_format(queries);
    let (Some(in_index), Some(in_head), Some(_)) = (in_index, in_head, format) else { return None };
    let folds = folds_case(queries);
    let names: BTreeSet<String> = in_index.into_iter().chain(in_head).collect();
    let tracked: HashSet<String> = names.iter().map(|name| composed_path(name, folds)).collect();
    let entries: HashSet<(u64, u64)> = names.iter().filter_map(|name| entry_id(&root.join(name))).collect();
    let held: Vec<Held> = held
        .into_iter()
        .filter(|copy| !under_any(&composed_path(&copy.path, folds), &tracked))
        .filter(|copy| entry_id(&root.join(&copy.exact)).is_some_and(|entry| !entries.contains(&entry)))
        .collect();
    let ids = queries.blob_ids(&held.iter().map(|copy| copy.data.as_slice()).collect::<Vec<_>>())?;
    let copies: BTreeMap<&str, (String, String, &[u8])> =
        held.iter().zip(ids).map(|(copy, id)| (copy.path.as_str(), (copy.path[ROLLBACK_FOLDER.len() + 1..].to_string(), id, copy.data.as_slice()))).collect();
    let committed = committed_versions(queries, &originals(copies.values()))?;
    let copies: BTreeMap<&str, (String, String, &[u8])> =
        copies.into_iter().filter(|(_, (original, id, _))| committed.contains(&(original.clone(), id.clone()))).collect();
    if copies.is_empty() {
        return Some(Vec::new());
    }
    let at_head = versions_at_head(queries, &originals(copies.values()))?;
    Some(
        copies
            .into_iter()
            .map(|(path, (original, id, data))| KeptCopy {
                path: path.to_string(),
                fix_committed: at_head.get(&original) != Some(&id) && on_disk(&root.join(&original)).as_deref() != Some(data),
            })
            .collect(),
    )
}

/// Tell whether git tracks a path or a folder above it. Takes the path's key and the tracked keys.
/// Returns the answer.
fn under_any(key: &str, tracked: &HashSet<String>) -> bool {
    let mut here = key;
    loop {
        if tracked.contains(here) {
            return true;
        }
        match here.rfind('/') {
            Some(end) => here = &here[..end],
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
fn originals<'a>(copies: impl Iterator<Item = &'a (String, String, &'a [u8])>) -> Vec<String> {
    copies.map(|(original, _, _)| original.clone()).collect::<BTreeSet<_>>().into_iter().collect()
}
