//! Names a repository in a record of trees by the text of its real path, as main writes it, and
//! tells whether a named repository's folder is still there.

use std::path::{Path, PathBuf};

use saw_platform::programs::git::inside_a_repository::resolved_place;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// Name a repository in a record of trees. Takes its root. Returns the text of its real path, or
/// None for a root saw cannot resolve.
pub(super) fn written_as(root: &Path) -> Option<SurrogateText> {
    text_of(&resolved_place(root)?)
}

/// Tell whether an entry's name is the given text. Takes the name and the text. Returns the answer,
/// comparing code points.
pub(super) fn same_text(named: &Value, text: &SurrogateText) -> bool {
    named.to_surrogate_text().is_some_and(|named| named.code_points() == text.code_points())
}

/// Tell whether an entry names a folder that is there, as `os.path.isdir` tells it. Takes the name.
/// Returns the answer, no for a name that cannot be a path.
pub(super) fn names_a_folder(named: &Value) -> bool {
    named.to_surrogate_text().and_then(|text| path_of(&text)).is_some_and(|path| path.is_dir())
}

#[cfg(unix)]
fn text_of(path: &Path) -> Option<SurrogateText> {
    Some(saw_platform::files::path_text(path))
}

#[cfg(unix)]
fn path_of(text: &SurrogateText) -> Option<PathBuf> {
    saw_platform::files::path_of_text(text)
}

#[cfg(windows)]
fn text_of(path: &Path) -> Option<SurrogateText> {
    path.to_str().map(|text| SurrogateText::Text(text.to_string()))
}

#[cfg(windows)]
fn path_of(text: &SurrogateText) -> Option<PathBuf> {
    text.as_str().map(PathBuf::from)
}
