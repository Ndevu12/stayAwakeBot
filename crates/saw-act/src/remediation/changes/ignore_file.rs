//! Strips git-marker lines from a `.gitignore`, and keeps the rollback store out of commits.

use std::io;
use std::path::Path;

use saw_detect::signatures::Signature;
use saw_utils::characters::is_space;
use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::program_text::{decoded_text, split_lines};

use super::SAW_DIR;
use crate::remediation::footprint::{line_marker_strip, lines_beside_markers, marker_patterns};

const IGNORE_FILE: &str = ".gitignore";
const ROLLBACK_COMMENT: &str = "# Remediation rollback copies (kept local, never committed)";

/// The git-marker patterns that apply to a `.gitignore`, compiled once.
pub struct GitignoreMarkers(Vec<Pattern>);

impl GitignoreMarkers {
    /// Compile the git-marker patterns of the signatures that apply to a `.gitignore`.
    pub fn new(signatures: &[Signature]) -> Result<GitignoreMarkers, PatternError> {
        Ok(GitignoreMarkers(marker_patterns(IGNORE_FILE, signatures)?))
    }

    /// The `.gitignore` text without its marker lines and the lines beside them, unchanged when it holds none.
    pub fn strip(&self, text: &str) -> Result<String, PatternError> {
        Ok(line_marker_strip(text, &self.0, lines_beside_markers(IGNORE_FILE))?.unwrap_or_else(|| text.into()))
    }
}

/// Add the rollback store to a repository's `.gitignore`, true when the file changed.
pub fn ensure_ignored(root: &Path) -> io::Result<bool> {
    let ignore_file = root.join(IGNORE_FILE);
    if ignore_file.is_symlink() {
        return Ok(false);
    }
    let text = if ignore_file.exists() { decoded_text(&std::fs::read(&ignore_file)?) } else { String::new() };
    let present: Vec<&str> = split_lines(&text).into_iter().map(|line| line.trim_matches(is_space)).collect();
    let rollback_pattern = format!("{SAW_DIR}/");
    if present.contains(&rollback_pattern.as_str()) {
        return Ok(false);
    }
    let mut block = Vec::new();
    if !present.contains(&ROLLBACK_COMMENT) {
        block.push(ROLLBACK_COMMENT);
    }
    block.push(&rollback_pattern);
    let head = if text.trim_matches(is_space).is_empty() { String::new() } else { format!("{}\n\n", text.trim_end_matches('\n')) };
    std::fs::write(&ignore_file, format!("{head}{}\n", block.join("\n")))?;
    Ok(true)
}
