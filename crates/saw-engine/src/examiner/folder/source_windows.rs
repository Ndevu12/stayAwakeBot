//! Reads a folder's file for the confirmed content checks: whole when it fits the size limit, else
//! in overlapping windows over every byte.

use std::io::{Read, Seek, SeekFrom};

use saw_detect::extensions::{extension_of, is_source_ext};

use saw_detect::matchers::FilePath;

use super::Folder;
use crate::examiner::content::{BINARY_SNIFF_BYTES, content_was_read, texts_in_windows, without_nul};

impl Folder {
    /// Read a file for the confirmed content checks. Takes its name. Returns `(lines before, text)`
    /// per window: one window when the file fits the size limit, else overlapping windows over every
    /// byte, keeping only the runs of text of a binary.
    pub fn source_windows(&self, name: &FilePath) -> Vec<(u64, String)> {
        let Some(path) = self.path_of(name) else { return Vec::new() };
        let extension = extension_of(name.shown());
        let Some(size) = self.regular_size(name, &path) else { return Vec::new() };
        if !self.over_the_limit(size) {
            let text = if is_source_ext(&extension) { self.read_text(name) } else { self.text_beyond_source(name) };
            return text.map(|text| vec![(0, text)]).unwrap_or_default();
        }
        let Some(mut file) = self.open(name, &path) else { return Vec::new() };
        let mut first_bytes = Vec::new();
        let sniffed = (&mut file).take(BINARY_SNIFF_BYTES as u64).read_to_end(&mut first_bytes).and_then(|_| file.seek(SeekFrom::Start(0)));
        if let Err(error) = sniffed {
            self.gaps.note_unreadable(name, &path, &error);
            return Vec::new();
        }
        let (found, stopped) = texts_in_windows(&mut file, size, self.max_file_bytes, content_was_read(&extension, &first_bytes));
        if let Some(error) = stopped {
            self.gaps.note_unreadable(name, &path, &error);
        }
        found
    }

    fn text_beyond_source(&self, name: &FilePath) -> Option<String> {
        let raw = self.read_bytes(name, None).filter(|raw| !raw.is_empty())?;
        Some(String::from_utf8_lossy(&without_nul(&raw)).into_owned())
    }
}
