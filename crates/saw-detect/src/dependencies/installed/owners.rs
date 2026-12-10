//! Names the project an install outside the scanned folder belongs to, and the folder of that
//! project it sits in.

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::files::path_text;
use saw_platform::sandbox::paths::real_path;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::posix_paths::PurePosixPath;

use super::text_of_code_points;

fn parent_of(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
}

/// Find the project an install belongs to. Takes the install's real folder. Returns the nearest
/// folder at or above the one holding it that contains `.git`, or the one holding it when there is
/// none.
pub(super) fn project_of(real_tree: &Path) -> PathBuf {
    let start = parent_of(real_tree);
    start.ancestors().find(|folder| fs::metadata(folder.join(".git")).is_ok()).unwrap_or(start).to_path_buf()
}

/// Find the install folder that holds a package. Takes the package's real folder. Returns the
/// folder above it, or above its scope.
pub(super) fn holding_install(package: &Path) -> PathBuf {
    let parent = parent_of(package);
    let scoped = parent.file_name().is_some_and(|name| name.as_encoded_bytes().first() == Some(&b'@'));
    if scoped { parent_of(parent).to_path_buf() } else { parent.to_path_buf() }
}

/// Name the folder of a project that holds an install. Takes the project and the install's real
/// folder. Returns it written with `/`, `.` when the install sits at the top of the project or
/// when the folder cannot be named.
pub(super) fn folder_of(project: &Path, real_tree: &Path) -> SurrogateText {
    let holder = PurePosixPath::new(&path_text(&real_path(parent_of(real_tree))).code_points());
    let project = PurePosixPath::new(&path_text(&real_path(project)).code_points());
    holder.relative_to(&project).map_or_else(|| SurrogateText::Text(".".to_string()), |relative| text_of_code_points(&relative.text()))
}
