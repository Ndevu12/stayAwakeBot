//! Turns a file's bytes into the text the matchers read, wherever the bytes come from: a binary
//! told from text, the NUL bytes dropped, and a file too large to read whole read in windows.

use std::io::{self, Read};

use saw_detect::extensions::is_source_ext;
use saw_platform::files::windows;

/// How many leading bytes tell a binary file from a text file.
pub const BINARY_SNIFF_BYTES: usize = 8192;

/// What stands between the head and the tail of a file too large to read whole.
pub const TRUNCATION_MARKER: &[u8] = b"\n/*\xe2\x80\xa6stayawake-truncated\xe2\x80\xa6*/\n";

/// How many bytes each window of a file read in windows shares with the one before it.
pub const SOURCE_WINDOW_OVERLAP: usize = 65_536;

/// The shortest run of text kept from a binary file.
const SHORTEST_RUN_OF_TEXT: usize = 16;

/// Read file bytes as text. Takes the bytes and the file's extension. Returns the text, NUL bytes
/// dropped from a source file, or None for a binary.
pub fn text_of(raw: &[u8], extension: &str) -> Option<String> {
    if raw[..raw.len().min(BINARY_SNIFF_BYTES)].contains(&0) {
        if !is_source_ext(extension) {
            return None;
        }
        return Some(String::from_utf8_lossy(&without_nul(raw)).into_owned());
    }
    Some(String::from_utf8_lossy(raw).into_owned())
}

/// Tell whether a file's content is read. Takes its extension and its first bytes. Returns false
/// for a binary that is not source.
pub fn content_was_read(extension: &str, first_bytes: &[u8]) -> bool {
    !first_bytes[..first_bytes.len().min(BINARY_SNIFF_BYTES)].contains(&0) || is_source_ext(extension)
}

/// Drop every NUL byte. Takes the bytes. Returns them without NUL bytes.
pub fn without_nul(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().copied().filter(|byte| *byte != 0).collect()
}

/// Read a file too large to read whole as overlapping windows over every byte. Takes the reader,
/// the file's size, the size limit and whether its content is read as text. Returns `(lines before,
/// text)` per window, keeping only the runs of text of a binary, and the error a read stopped at.
pub fn texts_in_windows(reader: &mut impl Read, size: u64, max_file_bytes: i64, is_text: bool) -> (Vec<(u64, String)>, Option<io::Error>) {
    let Some(window) = usize::try_from(max_file_bytes).ok().filter(|window| *window > 0) else { return (Vec::new(), None) };
    let (read, stopped) = windows(reader, size, window, SOURCE_WINDOW_OVERLAP);
    let found = read
        .into_iter()
        .filter_map(|window| {
            let bytes = without_nul(&window.bytes);
            let text = if is_text { Some(String::from_utf8_lossy(&bytes).into_owned()) } else { runs_of_text(&bytes) };
            text.map(|text| (window.lines_before as u64, text))
        })
        .collect();
    (found, stopped)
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
