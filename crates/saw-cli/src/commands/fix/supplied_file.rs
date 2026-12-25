//! Reads the file an operator supplies to replace an uncertain one.

use saw_utils::characters::is_space;

/// Read the replacement file at a typed path, None when the path is empty or cannot be read.
pub fn read_supplied_file(path: &str) -> Option<Vec<u8>> {
    let path = path.trim_matches(is_space);
    if path.is_empty() {
        return None;
    }
    std::fs::read(path).ok()
}
