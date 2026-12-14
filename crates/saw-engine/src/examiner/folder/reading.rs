//! Reads a folder's files as main's scan reads them: their bytes, their text, and the head and the
//! tail of a source file too large to read whole.

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::path::Path;

use saw_detect::extensions::{extension_of, is_source_ext};
use saw_detect::write_sinks::sink_label;
use saw_platform::files::{Follow, ReadError, head_and_tail, open_regular};
use saw_platform::sandbox::paths::real_path;

use saw_detect::matchers::FilePath;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::Folder;
use crate::examiner::content::{TRUNCATION_MARKER, text_of};

impl Folder {
    /// Read a file's bytes. Takes its name and the most bytes to read, when limited. Returns them, or
    /// None for a file that is gone, is not a regular file, is over the size limit when the read is
    /// not limited, is a link into a sensitive file, or cannot be read, which is recorded.
    pub fn read_bytes(&self, name: &FilePath, limit: Option<usize>) -> Option<Vec<u8>> {
        let path = self.path_of(name)?;
        let found = fs::symlink_metadata(&path).ok()?;
        let found = if found.file_type().is_symlink() { fs::metadata(&path).ok()? } else { found };
        if !found.is_file() || (limit.is_none() && self.over_the_limit(found.len())) {
            return None;
        }
        let file = self.open(name, &path)?;
        let mut bytes = Vec::new();
        let read = match limit.filter(|limit| *limit > 0) {
            Some(limit) => file.take(limit as u64).read_to_end(&mut bytes),
            None => (&file).read_to_end(&mut bytes),
        };
        match read {
            Ok(_) => Some(bytes),
            Err(error) => {
                self.gaps.note_unreadable(name, &path, &error);
                None
            }
        }
    }

    /// Read a file's text. Takes its name. Returns the text, the head and the tail of a source file
    /// over the size limit, or None for a file that is gone, is not a regular file, is a binary or
    /// is over the size limit without being source.
    pub fn read_text(&self, name: &FilePath) -> Option<String> {
        let path = self.path_of(name)?;
        let extension = extension_of(name.shown());
        let size = self.regular_size(name, &path)?;
        let raw = if self.over_the_limit(size) {
            if !is_source_ext(&extension) {
                return None;
            }
            self.head_and_tail(&path)
        } else {
            self.read_bytes(name, None)?
        };
        text_of(&raw, &extension)
    }

    /// Return the size of a regular file, following a link at its name. Takes its name and path.
    /// Returns the size, or None for a file that is gone, is not a regular file, or cannot be looked
    /// at, which is recorded.
    pub(super) fn regular_size(&self, name: &FilePath, path: &Path) -> Option<u64> {
        match fs::metadata(path) {
            Ok(found) => found.is_file().then(|| found.len()),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => {
                self.gaps.note_unreadable(name, path, &error);
                None
            }
        }
    }

    /// Tell whether a size is over the scan's size limit. Takes the size. Returns the answer.
    pub(super) fn over_the_limit(&self, size: u64) -> bool {
        i64::try_from(size).map_or(true, |size| size > self.max_file_bytes)
    }

    /// Open a file for reading, unless a link at its name leads into a sensitive file, and record an
    /// open that fails. Takes its name and path. Returns the open file, or None.
    pub(super) fn open(&self, name: &FilePath, path: &Path) -> Option<File> {
        if self.leads_into_a_sensitive_file(path) {
            return None;
        }
        match open_regular(path, Follow::Links, None) {
            Ok((file, _)) => Some(file),
            Err(stopped) => {
                self.note_not_opened(name, path, stopped);
                None
            }
        }
    }

    /// Record why a file found regular was not opened. Takes its name, its path and why.
    fn note_not_opened(&self, name: &FilePath, path: &Path, stopped: ReadError) {
        let error = match stopped {
            ReadError::Unreadable(error) => error,
            _ if fs::metadata(path).is_ok_and(|found| found.is_dir()) => io::Error::from(ErrorKind::IsADirectory),
            _ => io::Error::from(ErrorKind::Other),
        };
        self.gaps.note_unreadable(name, path, &error);
    }

    fn head_and_tail(&self, path: &Path) -> Vec<u8> {
        let file_name = FilePath::new(path.file_name().map_or_else(|| SurrogateText::from(""), |part| super::exact_name(Path::new(part))));
        if self.leads_into_a_sensitive_file(path) {
            return Vec::new();
        }
        let half = u64::try_from(self.max_file_bytes.div_euclid(2).max(1)).unwrap_or(1);
        match head_and_tail(path, half, Follow::Links) {
            Ok((head, tail)) => [head.as_slice(), TRUNCATION_MARKER, tail.as_slice()].concat(),
            Err(stopped) => {
                self.note_not_opened(&file_name, path, stopped);
                Vec::new()
            }
        }
    }

    fn leads_into_a_sensitive_file(&self, path: &Path) -> bool {
        if !fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink()) {
            return false;
        }
        let Ok(target) = fs::read_link(path) else { return false };
        let resolved = real_path(path);
        if matches!(sink_label(&target.to_string_lossy(), &resolved.to_string_lossy()), Ok(None)) {
            return false;
        }
        self.gaps.record_coverage_note_once(format!(
            "`{}` points at a sensitive file outside this folder, so its content was not read into this report.",
            self.shown(path)
        ));
        true
    }
}
