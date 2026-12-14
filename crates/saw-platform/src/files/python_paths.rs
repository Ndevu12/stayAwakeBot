//! Joins and normalises a path the way Python's `os.path` does with the text it holds for the path,
//! every byte of the path kept.

use std::path::{Path, PathBuf};

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::posix_paths::{is_absolute, join, normalised};

use super::path_text::{path_of_text, path_text};

/// Write the text Python holds for a path back into that path. Takes its code points, read from
/// paths and joined with plain text. Returns the path.
pub fn path_of_points(points: Vec<u32>) -> PathBuf {
    let text = SurrogateText::from_code_points(points);
    path_of_text(&text).unwrap_or_else(|| PathBuf::from(text.with_surrogates_replaced()))
}

/// Tell whether a path's text starts at the root, as `os.path.isabs` does on a slash-separated
/// path. Takes the path. Returns the answer.
pub fn starts_at_root(path: &Path) -> bool {
    is_absolute(&path_text(path).code_points())
}

/// Join a value to a folder as `os.path.join` does. Takes the folder and the value. Returns the
/// path, the value itself when it starts at the root.
pub fn joined(folder: &Path, value: &Path) -> PathBuf {
    path_of_points(join(&path_text(folder).code_points(), &path_text(value).code_points()))
}

/// Normalise a path as `os.path.normpath` does. Takes the path. Returns it, `.` for an empty one.
pub fn normpath(path: &Path) -> PathBuf {
    path_of_points(normalised(&path_text(path).code_points()))
}
