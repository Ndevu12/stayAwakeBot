//! Says why a path named on the command line gave nothing to scan, as main's `_why_nothing_at`
//! says it.

use std::path::{Path, PathBuf};

use saw_platform::files::{may_execute, path_of_text};
use saw_platform::sandbox::paths::expand_user_path;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;
use saw_platform::files::presence::{anything_at, is_regular_file};

/// The most characters of a path a reason quotes.
const SHOWN_PATH_LIMIT: usize = 4096;

/// Say why a requested path gave nothing to scan. Takes the path or pattern as given and the home
/// folder `~` names. Returns the reason, naming the path.
pub fn why_nothing_at(pattern: &SurrogateText, home: &Path) -> String {
    let shown = plain(pattern, SHOWN_PATH_LIMIT);
    if ['*', '?', '['].iter().any(|magic| pattern.view().contains(*magic)) {
        return format!("{shown} matched nothing");
    }
    let mut folder = parent_of(&expand_user_path(&path_of_text(pattern).unwrap_or_default(), home));
    while !anything_at(&folder) && folder != parent_of(&folder) {
        folder = parent_of(&folder);
    }
    if is_regular_file(&folder).unwrap_or(false) {
        let file = plain(&SurrogateText::from(folder.to_string_lossy().as_ref()), SHOWN_PATH_LIMIT);
        return format!("{shown} does not exist: {file} is a file, not a folder");
    }
    if anything_at(&folder) && !may_execute(&folder) {
        let inside = plain(&SurrogateText::from(folder.to_string_lossy().as_ref()), SHOWN_PATH_LIMIT);
        return format!("{shown} is inside {inside}, which this account cannot open");
    }
    format!("{shown} does not exist")
}

/// Name a path's parent as Python's `Path.parent` names it: `.` for a relative path of one part,
/// the path itself for a root. Takes the path. Returns the parent.
fn parent_of(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if parent.as_os_str().is_empty() => PathBuf::from("."),
        Some(parent) => parent.to_path_buf(),
        None if path.as_os_str().is_empty() => PathBuf::from("."),
        None => path.to_path_buf(),
    }
}
