//! Walks an npm package's own folder for its JavaScript-family source files, one at a time.

use std::fs::DirEntry;
use std::path::PathBuf;

use saw_utils::encodings::surrogate_text::SurrogateText;

use super::layout::is_installed_dir_name;
use super::{MAX_TREE_DEPTH, ScanPlace};

const SOURCE_EXTENSIONS: [&str; 8] = [".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".cts", ".mts"];
const MAX_PACKAGE_SOURCE_FILES: usize = 2000;

/// The source files of one package, found as they are asked for.
pub(super) struct SourceWalk<'a> {
    place: &'a ScanPlace,
    folders: Vec<(PathBuf, usize)>,
    listing: std::vec::IntoIter<DirEntry>,
    depth: usize,
    count: usize,
    truncated: &'a mut bool,
    stopped: bool,
}

impl<'a> SourceWalk<'a> {
    /// Start a walk. Takes the package's folder, the scanned folder and the flag to set when the
    /// walk stops at its cap. Returns the walk.
    pub(super) fn new(package_dir: PathBuf, place: &'a ScanPlace, truncated: &'a mut bool) -> SourceWalk<'a> {
        SourceWalk { place, folders: vec![(package_dir, 0)], listing: Vec::new().into_iter(), depth: 0, count: 0, truncated, stopped: false }
    }

    /// Move to the next folder that can be listed. Returns whether one was left.
    fn next_folder(&mut self) -> bool {
        while let Some((folder, depth)) = self.folders.pop() {
            if depth > MAX_TREE_DEPTH {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(&folder).and_then(|entries| entries.collect::<std::io::Result<Vec<_>>>()) else { continue };
            self.listing = entries.into_iter();
            self.depth = depth;
            return true;
        }
        false
    }
}

impl Iterator for SourceWalk<'_> {
    type Item = SurrogateText;

    fn next(&mut self) -> Option<SurrogateText> {
        while !self.stopped {
            let Some(entry) = self.listing.next() else {
                if self.next_folder() {
                    continue;
                }
                return None;
            };
            let Ok(kind) = entry.file_type() else { continue };
            let name = entry.file_name();
            if kind.is_dir() {
                if !is_installed_dir_name(&name) {
                    self.folders.push((entry.path(), self.depth + 1));
                }
                continue;
            }
            if !kind.is_file() || !SOURCE_EXTENSIONS.iter().any(|extension| name.as_encoded_bytes().ends_with(extension.as_bytes())) {
                continue;
            }
            if self.count >= MAX_PACKAGE_SOURCE_FILES {
                *self.truncated = true;
                self.stopped = true;
                return None;
            }
            self.count += 1;
            if let Some(relative) = self.place.relative_text(&entry.path()) {
                return Some(relative);
            }
        }
        None
    }
}
