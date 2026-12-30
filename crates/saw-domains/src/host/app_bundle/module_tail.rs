//! Reads the last lines of one module and tells whether they look modified.

use std::fs;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::Path;

use saw_platform::files::{open_regular, Follow};
use saw_utils::characters::is_space;

const PAD_MIN: usize = 50;
const BODY_MIN: usize = 40;
const TRAILING_LINES_MAX: usize = 12;
const PAD_JUMP_MIN: usize = 24;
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
    read_tail(&mut file, 0, size, TRAILING_LINES_MAX)
}

/// Read the last lines of a module packed inside an archive, and the whole line above them.
pub fn packed_tail(file: &mut (impl Read + Seek), start: u64, size: u64) -> ModuleTail {
    read_tail(file, start, size, TRAILING_LINES_MAX + 1)
}

/// Read the given count of whole last lines of a stretch of a file, or why they were not read.
fn read_tail(file: &mut (impl Read + Seek), start: u64, size: u64, kept: usize) -> ModuleTail {
    if size < (PAD_MIN + BODY_MIN) as u64 {
        return ModuleTail::Read(Vec::new());
    }
    let mut parts: Vec<Vec<u8>> = Vec::new();
    let (mut position, mut newlines, mut read) = (size, 0, 0);
    while position > 0 {
        let step = (if parts.is_empty() { FIRST_READ_BYTES } else { SUBSEQUENT_READ_BYTES }).min(position);
        position -= step;
        let mut chunk = Vec::new();
        if file.seek(SeekFrom::Start(start + position)).is_err() || file.by_ref().take(step).read_to_end(&mut chunk).is_err() {
            return ModuleTail::Unreadable;
        }
        newlines += chunk.iter().filter(|byte| **byte == b'\n').count();
        parts.push(chunk);
        read += step;
        if newlines > kept {
            break;
        }
        if read > MAX_TAIL_BYTES {
            return ModuleTail::TooFarBack;
        }
    }
    let tail: Vec<u8> = parts.into_iter().rev().flatten().collect();
    let end = tail.iter().rposition(|byte| !matches!(byte, b'\r' | b'\n')).map_or(0, |at| at + 1);
    let lines: Vec<Vec<u8>> = tail[..end].split(|byte| *byte == b'\n').map(<[u8]>::to_vec).collect();
    let first = lines.len().saturating_sub(kept);
    ModuleTail::Read(lines[first..].to_vec())
}

/// Find the first of the lines that shows the module modified. Takes the lines. Returns that
/// line's padding in bytes and the characters of content from it on, or none.
pub fn appended_line(lines: &[Vec<u8>]) -> Option<(usize, usize)> {
    for (index, raw) in lines.iter().enumerate() {
        let pad = padding(raw);
        if pad < PAD_MIN {
            continue;
        }
        let content = content_characters(&lines[index..]);
        if content >= BODY_MIN {
            return Some((pad, content));
        }
    }
    None
}

/// Find the first of the last `TRAILING_LINES_MAX` lines padded at least `PAD_JUMP_MIN` past the nearest content line
/// above it and holding enough content from it on, giving its padding in bytes and its content characters.
pub fn abruptly_padded_line(lines: &[Vec<u8>]) -> Option<(usize, usize)> {
    let first = lines.len().saturating_sub(TRAILING_LINES_MAX);
    for index in first..lines.len() {
        let pad = padding(&lines[index]);
        let above = lines[..index].iter().rev().find(|line| content_characters(std::slice::from_ref(*line)) > 0).map_or(0, |line| padding(line));
        if pad < PAD_MIN || pad.saturating_sub(above) < PAD_JUMP_MIN {
            continue;
        }
        let content = content_characters(&lines[index..]);
        if content >= BODY_MIN {
            return Some((pad, content));
        }
    }
    None
}

/// Measure a line's padding in bytes, a carriage return at its end set aside.
fn padding(raw: &[u8]) -> usize {
    let end = raw.iter().rposition(|byte| *byte != b'\r').map_or(0, |at| at + 1);
    indent(&raw[..end])
}

/// Count the characters of content in lines, the padding around each set aside.
fn content_characters(lines: &[Vec<u8>]) -> usize {
    lines.iter().map(|line| String::from_utf8_lossy(line).trim_matches(is_space).chars().count()).sum()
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
