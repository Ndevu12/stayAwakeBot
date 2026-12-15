//! Says why a path named on the command line gave nothing to scan, as main's `_why_nothing_at`
//! says it.

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::files::may_execute;
use saw_platform::sandbox::paths::expand_user;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

/// The most characters of a path a reason quotes.
const SHOWN_PATH_LIMIT: usize = 4096;

/// Say why a requested path gave nothing to scan. Takes the path or pattern as given and the home
/// folder `~` names. Returns the reason, naming the path.
pub fn why_nothing_at(pattern: &str, home: &Path) -> String {
    let shown = plain(&SurrogateText::from(pattern), SHOWN_PATH_LIMIT);
    if pattern.contains(['*', '?', '[']) {
        return format!("{shown} matched nothing");
    }
    let mut folder = parent_of(&expand_user(pattern, home));
    while !lexists(&folder) && folder != parent_of(&folder) {
        folder = parent_of(&folder);
    }
    if lexists(&folder) && !may_execute(&folder) {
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

/// Tell whether anything is at a path, a broken link included. Takes the path. Returns the answer.
fn lexists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}
