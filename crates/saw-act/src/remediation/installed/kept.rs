//! Reads the folders the operator asked to keep, and tells whether a path is one of them or holds one.

use std::path::{Path, PathBuf};

use saw_platform::files::{self, FileId, Follow, path_of_text};
use saw_platform::sandbox::paths::real_path_or_as_written;
use saw_utils::characters::{is_space, point_holds};
use saw_utils::encodings::surrogate_text::SurrogateText;

/// List the kept folders that name a place in this checkout, each a path under the root.
pub fn kept_paths(root: &Path, keep: &[SurrogateText]) -> Vec<PathBuf> {
    let base = real_path_or_as_written(root);
    let mut found = Vec::new();
    for entry in keep {
        let (absolute, parts) = spelled_parts(entry);
        if parts.is_empty() || absolute || parts.iter().any(|part| part.as_os_str() == "..") {
            continue;
        }
        let candidate = joined(root, &parts);
        if real_path_or_as_written(&candidate) != joined(&base, &parts) {
            continue;
        }
        found.push(candidate);
    }
    found
}

/// List the keep entries that name nothing in this checkout, or nothing on disk yet, as written.
pub fn unmatched_keep(root: &Path, keep: &[SurrogateText]) -> Vec<SurrogateText> {
    let named: Vec<PathBuf> = kept_paths(root, keep);
    let mut out = Vec::new();
    for entry in keep {
        let (absolute, parts) = spelled_parts(entry);
        if parts.is_empty() {
            continue;
        }
        let candidate = if absolute { joined(Path::new("/"), &parts) } else { joined(root, &parts) };
        if !named.contains(&candidate) || identity(&candidate).is_none() {
            out.push(entry.clone());
        }
    }
    out
}

/// Tell whether the operator asked for a path to stay: it is a kept folder or inside one.
pub fn kept_by_operator(path: &Path, root: &Path, keep: &[SurrogateText]) -> bool {
    if keep.is_empty() {
        return false;
    }
    let kept: Vec<FileId> = kept_paths(root, keep).iter().filter_map(|kept| identity(kept)).collect();
    !kept.is_empty() && up_to(path, root).iter().any(|place| identity(place).is_some_and(|found| kept.contains(&found)))
}

/// Tell whether anything the operator asked to keep lies inside a tree.
pub fn holds_a_kept_path(tree: &Path, root: &Path, keep: &[SurrogateText]) -> bool {
    let Some(target) = identity(tree) else { return false };
    kept_paths(root, keep).iter().any(|kept| up_to(kept, root).iter().skip(1).any(|parent| identity(parent) == Some(target)))
}

/// Name the file a path names, without following a link, or None when it names nothing.
pub(super) fn identity(path: &Path) -> Option<FileId> {
    files::identity(path, Follow::NoLinks).ok()
}

/// List a path and each of its parents down to the root, nearest first.
fn up_to(path: &Path, root: &Path) -> Vec<PathBuf> {
    let mut chain = vec![path.to_path_buf()];
    for parent in path.ancestors().skip(1) {
        chain.push(parent.to_path_buf());
        if parent == root {
            break;
        }
    }
    chain
}

/// Split a keep entry into whether it starts at the root and its POSIX parts without `.`, each a path.
fn spelled_parts(entry: &SurrogateText) -> (bool, Vec<PathBuf>) {
    let points = entry.code_points();
    let space = |point: &u32| point_holds(*point, is_space);
    let start = points.iter().position(|point| !space(point)).unwrap_or(points.len());
    let end = points.iter().rposition(|point| !space(point)).map_or(start, |last| last + 1);
    let spelled: Vec<u32> = points[start..end].iter().map(|point| if *point == u32::from('\\') { u32::from('/') } else { *point }).collect();
    let parts = spelled
        .split(|point| *point == u32::from('/'))
        .filter(|part| !part.is_empty() && *part != [u32::from('.')])
        .filter_map(|part| path_of_text(&SurrogateText::from_code_points(part.to_vec())))
        .collect();
    (spelled.first() == Some(&u32::from('/')), parts)
}

fn joined(base: &Path, parts: &[PathBuf]) -> PathBuf {
    parts.iter().fold(base.to_path_buf(), |path, part| path.join(part))
}
