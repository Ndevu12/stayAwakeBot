//! Reads a folder's file for the confirmed content checks: whole when it fits the size limit, else
//! in overlapping windows over every byte.

use std::io::{Read, Seek, SeekFrom};

use saw_detect::extensions::{extension_of, is_source_ext};
use saw_platform::files::windows;

use super::Folder;
use super::reading::{BINARY_SNIFF_BYTES, content_was_read, without_nul};

/// How much each window of a file too large to read whole shares with the next.
pub const SOURCE_WINDOW_OVERLAP: usize = 65_536;

/// The shortest run of text kept from a binary file.
const SHORTEST_RUN_OF_TEXT: usize = 16;

impl Folder {
    /// Read a file for the confirmed content checks. Takes its name. Returns `(lines before, text)`
    /// per window: one window when the file fits the size limit, else overlapping windows over every
    /// byte, keeping only the runs of text of a binary.
    pub fn source_windows(&self, name: &str) -> Vec<(u64, String)> {
        let Some(path) = self.path_of(name) else { return Vec::new() };
        let extension = extension_of(name);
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
        let Some(window) = usize::try_from(self.max_file_bytes).ok().filter(|window| *window > 0) else { return Vec::new() };
        let is_text = content_was_read(&extension, &first_bytes);
        let (read, stopped) = windows(&mut file, size, window, SOURCE_WINDOW_OVERLAP);
        let found = read
            .into_iter()
            .filter_map(|window| {
                let bytes = without_nul(&window.bytes);
                let text = if is_text { Some(String::from_utf8_lossy(&bytes).into_owned()) } else { runs_of_text(&bytes) };
                text.map(|text| (window.lines_before as u64, text))
            })
            .collect();
        if let Some(error) = stopped {
            self.gaps.note_unreadable(name, &path, &error);
        }
        found
    }

    fn text_beyond_source(&self, name: &str) -> Option<String> {
        let raw = self.read_bytes(name, None).filter(|raw| !raw.is_empty())?;
        Some(String::from_utf8_lossy(&without_nul(&raw)).into_owned())
    }
}

/// Keep the runs of text in a binary's bytes: each run of at least sixteen tabs, line ends and
/// printable ASCII characters. Takes the bytes. Returns the runs joined by line feeds, or None when
/// there are none.
fn runs_of_text(bytes: &[u8]) -> Option<String> {
    let is_text = |byte: &u8| matches!(byte, b'\t' | b'\n' | b'\r' | 0x20..=0x7e);
    let runs: Vec<&[u8]> = bytes.split(|byte| !is_text(byte)).filter(|run| run.len() >= SHORTEST_RUN_OF_TEXT).collect();
    if runs.is_empty() {
        return None;
    }
    Some(runs.iter().map(|run| String::from_utf8_lossy(run)).collect::<Vec<_>>().join("\n"))
}
