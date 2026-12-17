//! Lists the entries beside a location that are named after it with a mark.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::path_text;

/// List the entries beside a location named after it with a mark, in code-point order of their names.
pub fn marked_beside(location: &Path, mark: &str) -> io::Result<Vec<PathBuf>> {
    let mut prefix = location.file_name().unwrap_or_default().as_encoded_bytes().to_vec();
    prefix.extend_from_slice(mark.as_bytes());
    let parent = location.parent().unwrap_or(location);
    let listed = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
    let entries = match fs::read_dir(listed) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut found = Vec::new();
    for entry in entries {
        let name = entry?.file_name();
        if name.as_encoded_bytes().starts_with(&prefix) {
            found.push(parent.join(name));
        }
    }
    found.sort_by_cached_key(|path| {
        let text = path_text(path);
        if cfg!(windows) { text.view().lowercase().code_points() } else { text.code_points() }
    });
    Ok(found)
}
