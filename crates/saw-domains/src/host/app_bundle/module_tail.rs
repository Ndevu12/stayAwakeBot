//! Reads the last lines of one module and tells whether they look modified.

use std::fs;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::Path;

use saw_platform::files::{open_regular, Follow};
use saw_utils::characters::is_space;

const PAD_MIN: usize = 50;
const BODY_MIN: usize = 40;
const TRAILING_LINES_MAX: usize = 12;
const PAD_BYTES: [u8; 4] = [b' ', b'\t', 0x0b, 0x0c];
const PAD_NBSP: [u8; 2] = [0xc2, 0xa0];
const FIRST_READ_BYTES: u64 = 4096;
const SUBSEQUENT_READ_BYTES: u64 = 65536;
const MAX_TAIL_BYTES: u64 = 64 * 1024 * 1024;

/// What reading a module's last lines established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleTail {
    /// The lines read, none for a file too short to look modified, or gone.
    Read(Vec<Vec<u8>>),
    /// The last lines start further back than a tail is read.
    TooFarBack,
    /// The module could not be read, or is not a regular file.
    Unreadable,
}

/// Read a module's last lines without waiting on anything that is not a regular file. Takes the
/// module. Returns its last lines, or why they were not read.
pub fn tail_lines(path: &Path) -> ModuleTail {
    match fs::metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return ModuleTail::Read(Vec::new()),
        Err(_) => return ModuleTail::Unreadable,
        Ok(found) if !found.is_file() => return ModuleTail::Unreadable,
        Ok(_) => {}
    }
    let Ok((mut file, size)) = open_regular(path, Follow::Links, None) else { return ModuleTail::Unreadable };
    if size < (PAD_MIN + BODY_MIN) as u64 {
        return ModuleTail::Read(Vec::new());
    }
    let mut parts: Vec<Vec<u8>> = Vec::new();
    let (mut position, mut newlines, mut read) = (size, 0, 0);
    while position > 0 {
        let step = (if parts.is_empty() { FIRST_READ_BYTES } else { SUBSEQUENT_READ_BYTES }).min(position);
        position -= step;
        let mut chunk = Vec::new();
        if file.seek(SeekFrom::Start(position)).is_err() || (&mut file).take(step).read_to_end(&mut chunk).is_err() {
            return ModuleTail::Unreadable;
        }
        newlines += chunk.iter().filter(|byte| **byte == b'\n').count();
        parts.push(chunk);
        read += step;
        if newlines > TRAILING_LINES_MAX {
            break;
        }
        if read > MAX_TAIL_BYTES {
            return ModuleTail::TooFarBack;
        }
    }
    let tail: Vec<u8> = parts.into_iter().rev().flatten().collect();
    let end = tail.iter().rposition(|byte| !matches!(byte, b'\r' | b'\n')).map_or(0, |at| at + 1);
    let lines: Vec<Vec<u8>> = tail[..end].split(|byte| *byte == b'\n').map(<[u8]>::to_vec).collect();
    let first = lines.len().saturating_sub(TRAILING_LINES_MAX);
    ModuleTail::Read(lines[first..].to_vec())
}

/// Find the first of the lines that shows the module modified. Takes the lines. Returns that
/// line's padding in bytes and the characters of content from it on, or none.
pub fn appended_line(lines: &[Vec<u8>]) -> Option<(usize, usize)> {
    for (index, raw) in lines.iter().enumerate() {
        let end = raw.iter().rposition(|byte| *byte != b'\r').map_or(0, |at| at + 1);
        let pad = indent(&raw[..end]);
        if pad < PAD_MIN {
            continue;
        }
        let content_characters: usize = lines[index..]
            .iter()
            .map(|other| String::from_utf8_lossy(other).trim_matches(is_space).chars().count())
            .sum();
        if content_characters >= BODY_MIN {
            return Some((pad, content_characters));
        }
    }
    None
}

/// Measure the padding a line opens with: spaces, tabs, vertical tabs, form feeds and no-break
/// spaces. Takes the line. Returns its length in bytes.
fn indent(line: &[u8]) -> usize {
    let mut at = 0;
    while at < line.len() {
        if PAD_BYTES.contains(&line[at]) {
            at += 1;
        } else if line[at..].starts_with(&PAD_NBSP) {
            at += 2;
        } else {
            break;
        }
    }
    at
}
