//! Writes a path the operator can click, as main's `path_link` writes it: coloured and an OSC 8
//! `file:` link when colour is on, else the path as plain text.

use std::path::Path;

use saw_platform::files::path_text;
use saw_platform::sandbox::paths::real_path;
use saw_ui::palette::LINK;
use saw_ui::paint;
use saw_utils::safe_text::plain;

/// The most characters of a path a link shows.
const SHOWN_LIMIT: usize = 4096;

/// Write a path as clickable, coloured text when colour is on. Takes the path and whether colour is
/// on. Returns the text.
pub fn path_link(path: &Path, on: bool) -> String {
    let text = plain(&path_text(path), SHOWN_LIMIT);
    if !on {
        return text;
    }
    let uri = file_uri(&real_path(path));
    format!("\x1b]8;;{uri}\x1b\\{}\x1b]8;;\x1b\\", paint(&text, Some(LINK), true))
}

/// Write an absolute path in a `file:` URI, the form `Path.as_uri` writes. Takes the path. Returns the URI.
pub fn file_uri(path: &Path) -> String {
    let (drive, rest) = split_drive(path);
    format!("file:{}{}", quoted(&drive, b"/:"), quoted(&rest, b"/"))
}

/// Percent-encode bytes as `urllib.parse.quote` does. Takes the bytes and the marks kept as they are.
/// Returns the text.
fn quoted(bytes: &[u8], kept: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| if byte.is_ascii_alphanumeric() || b"_.-~".contains(byte) || kept.contains(byte) { char::from(*byte).to_string() } else { format!("%{byte:02X}") })
        .collect()
}

/// Split a Unix path into the URI's empty drive and its path after an empty authority. Takes the
/// path. Returns both.
#[cfg(unix)]
fn split_drive(path: &Path) -> (Vec<u8>, Vec<u8>) {
    use std::os::unix::ffi::OsStrExt;
    (Vec::new(), [b"//".as_slice(), path.as_os_str().as_bytes()].concat())
}

/// Split a Windows path into its drive or share, written for a URI, and the rest. Takes the path.
/// Returns both.
#[cfg(windows)]
fn split_drive(path: &Path) -> (Vec<u8>, Vec<u8>) {
    let mut bytes = path.to_string_lossy().replace('\\', "/").into_bytes();
    if bytes.starts_with(b"//?/") {
        bytes.drain(..4);
        if bytes.len() >= 4 && bytes[..4].eq_ignore_ascii_case(b"UNC/") {
            bytes = [b"//".as_slice(), &bytes[4..]].concat();
        }
    }
    if bytes.get(1) == Some(&b':') {
        let rest = bytes.split_off(2);
        return ([b"///".as_slice(), &bytes].concat(), rest);
    }
    if bytes.starts_with(b"//") {
        let share_end = bytes.iter().enumerate().skip(2).filter(|(_, byte)| **byte == b'/').nth(1).map_or(bytes.len(), |(at, _)| at);
        let rest = bytes.split_off(share_end);
        return (bytes, rest);
    }
    (Vec::new(), [b"//".as_slice(), &bytes].concat())
}
