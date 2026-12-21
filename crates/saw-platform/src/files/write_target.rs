//! Tells whether saw may write or delete at a path without leaving the folder it works in.

use std::path::Path;

use super::presence::is_link;
use crate::sandbox::paths::real_path_or_as_written;

/// Tell whether writing or deleting at a path stays inside a root: no link at the path, and inside once links are followed.
pub fn is_safe_write_target(path: &Path, root: &Path) -> bool {
    !is_link(path) && real_path_or_as_written(path).starts_with(real_path_or_as_written(root))
}
