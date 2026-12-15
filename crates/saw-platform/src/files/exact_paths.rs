//! Joins, normalises and tests slash-separated paths, every byte of each path kept.

use std::path::{Path, PathBuf};

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::posix_paths::{is_absolute, join, normalised as normalised_points};

use super::path_text::{path_of_text, path_text};

/// Build the path a run of code points names, each lone surrogate back to its byte.
pub fn from_code_points(points: Vec<u32>) -> PathBuf {
    let text = SurrogateText::from_code_points(points);
    path_of_text(&text).unwrap_or_else(|| PathBuf::from(text.with_surrogates_replaced()))
}

/// Tell whether a slash-separated path starts at the root.
pub fn starts_at_root(path: &Path) -> bool {
    is_absolute(&path_text(path).code_points())
}

/// Join a value to a folder, the value alone when it starts at the root.
pub fn joined(folder: &Path, value: &Path) -> PathBuf {
    from_code_points(join(&path_text(folder).code_points(), &path_text(value).code_points()))
}

/// Normalise a path, dropping empty and `.` parts and folding `..`, with `.` for an empty one.
pub fn normalised(path: &Path) -> PathBuf {
    from_code_points(normalised_points(&path_text(path).code_points()))
}
