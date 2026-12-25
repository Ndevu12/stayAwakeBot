//! Tells whether saw may write or delete at a path without leaving the folder it works in.

use std::path::{Component, Path};

use super::presence::is_link;
use crate::sandbox::paths::real_path_or_as_written;

/// Tell whether writing or deleting at a path stays inside a root, with no link at the path or on the way to it.
pub fn is_safe_write_target(path: &Path, root: &Path) -> bool {
    !is_link(path) && is_reached_directly(path, root) && real_path_or_as_written(path).starts_with(real_path_or_as_written(root))
}

/// Tell whether a path lies in a root, named as given or resolved, with no link on the way to it.
pub fn is_reached_directly(path: &Path, root: &Path) -> bool {
    let resolved = real_path_or_as_written(root);
    [root, &resolved].into_iter().find_map(|top| Some((top, path.strip_prefix(top).ok()?))).is_some_and(|(top, within)| {
        !within.components().any(|part| part == Component::ParentDir) && !passes_through_a_link(top, within)
    })
}

/// Tell whether a folder between a root and a path in it is a link.
pub fn passes_through_a_link(root: &Path, relative: &Path) -> bool {
    let mut here = root.to_path_buf();
    let parts: Vec<_> = relative.components().collect();
    parts.iter().take(parts.len().saturating_sub(1)).any(|part| {
        here.push(part);
        is_link(&here)
    })
}
