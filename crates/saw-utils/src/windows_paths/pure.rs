//! A Windows path read as `PureWindowsPath` reads it.

use super::{BACKSLASH, DOT, Split, lowered, named_parts, split_root, with_backslashes};

const QUESTION_MARK: u32 = '?' as u32;

/// A path read as `PureWindowsPath` reads it: its drive, its root and its named parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PureWindowsPath {
    drive: Vec<u32>,
    root: Vec<u32>,
    parts: Vec<Vec<u32>>,
}

/// Tell whether a part of a share's name is one `?.` holds, as Python's `in` reads it. Takes the
/// part. Returns the answer.
fn is_in_question_dot(part: &[u32]) -> bool {
    matches!(part, [] | [QUESTION_MARK] | [DOT] | [QUESTION_MARK, DOT])
}

impl PureWindowsPath {
    /// Read a path. Takes its text. Returns it with empty and `.` parts dropped.
    pub fn new(path: &[u32]) -> PureWindowsPath {
        let Split { drive, mut root, tail } = split_root(&with_backslashes(path));
        if root.is_empty() && drive.first() == Some(&BACKSLASH) && drive.last() != Some(&BACKSLASH) {
            let drive_parts: Vec<&[u32]> = drive.split(|point| *point == BACKSLASH).collect();
            if (drive_parts.len() == 4 && !is_in_question_dot(drive_parts[2])) || drive_parts.len() == 6 {
                root = vec![BACKSLASH];
            }
        }
        PureWindowsPath { drive, root, parts: named_parts(&tail) }
    }

    /// Return the named parts, the drive and root left out. Returns them.
    pub fn parts(&self) -> &[Vec<u32>] {
        &self.parts
    }

    /// Keep the drive, the root and the first parts. Takes how many parts to keep. Returns the
    /// shorter path.
    pub fn first_parts(&self, count: usize) -> PureWindowsPath {
        PureWindowsPath { drive: self.drive.clone(), root: self.root.clone(), parts: self.parts[..count.min(self.parts.len())].to_vec() }
    }

    /// Return the folder above, as `parent` does. Returns it, the path itself for a path with no
    /// named part.
    pub fn parent(&self) -> PureWindowsPath {
        self.first_parts(self.parts.len().saturating_sub(1))
    }

    /// Write the path as `str` writes it. Returns its text, `.` for an empty relative path.
    pub fn text(&self) -> Vec<u32> {
        let mut text = [self.drive.as_slice(), self.root.as_slice()].concat();
        if text.is_empty() && self.parts.first().is_some_and(|first| !split_root(first).drive.is_empty()) {
            text = vec![DOT, BACKSLASH];
        }
        text.extend(self.parts.join(&BACKSLASH));
        if text.is_empty() { vec![DOT] } else { text }
    }

    /// Write the path with forward slashes, as `as_posix` does. Returns its text.
    pub fn posix_text(&self) -> Vec<u32> {
        self.text().into_iter().map(|point| if point == BACKSLASH { '/' as u32 } else { point }).collect()
    }

    /// Find this path relative to a base, as `relative_to` does, case ignored. Takes the base.
    /// Returns the rest of the path, or None when the base is neither the path nor a folder above it.
    pub fn relative_to(&self, base: &PureWindowsPath) -> Option<PureWindowsPath> {
        let wanted = lowered(&base.text());
        let inside = (0..=self.parts.len()).rev().any(|count| lowered(&self.first_parts(count).text()) == wanted);
        inside.then(|| PureWindowsPath {
            drive: Vec::new(),
            root: Vec::new(),
            parts: self.parts.get(base.parts.len()..).unwrap_or_default().to_vec(),
        })
    }
}
