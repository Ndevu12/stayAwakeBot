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

/// How far above a module's last lines a read reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    LastLines,
    ContentLineAbove,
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
    read_tail(&mut file, 0, size, Reach::LastLines)
}

/// Read the last lines of a module packed inside an archive, back to the nearest line above them
/// with content.
pub fn packed_tail(file: &mut (impl Read + Seek), start: u64, size: u64) -> ModuleTail {
    read_tail(file, start, size, Reach::ContentLineAbove)
}

/// Read whole last lines of a stretch of a file, as far up as asked, or why they were not read.
fn read_tail(file: &mut (impl Read + Seek), start: u64, size: u64, reach: Reach) -> ModuleTail {
    if size < (PAD_MIN + BODY_MIN) as u64 {
        return ModuleTail::Read(Vec::new());
    }
    let mut parts: Vec<Vec<u8>> = Vec::new();
    let (mut position, mut read, mut counted) = (size, 0, LinesBack::default());
    while position > 0 {
        let step = (if parts.is_empty() { FIRST_READ_BYTES } else { SUBSEQUENT_READ_BYTES }).min(position);
        position -= step;
        let mut chunk = Vec::new();
        if file.seek(SeekFrom::Start(start + position)).is_err() || file.by_ref().take(step).read_to_end(&mut chunk).is_err() {
            return ModuleTail::Unreadable;
        }
        counted.take(&chunk);
        parts.push(chunk);
        read += step;
        if counted.reaches(reach) {
            break;
        }
        if read > MAX_TAIL_BYTES {
            return ModuleTail::TooFarBack;
        }
    }
    let tail: Vec<u8> = parts.into_iter().rev().flatten().collect();
    let end = tail.iter().rposition(|byte| !matches!(byte, b'\r' | b'\n')).map_or(0, |at| at + 1);
    let mut lines: Vec<Vec<u8>> = tail[..end].split(|byte| *byte == b'\n').map(<[u8]>::to_vec).collect();
    let last = lines.len().saturating_sub(TRAILING_LINES_MAX);
    let first = match reach {
        Reach::LastLines => last,
        Reach::ContentLineAbove => (0..last).rev().find(|at| content_characters(std::slice::from_ref(&lines[*at])) > 0).unwrap_or(0),
    };
    ModuleTail::Read(lines.split_off(first))
}

/// The line breaks met reading a stretch back from its end, the breaks it ends with left out.
#[derive(Default)]
struct LinesBack {
    past_closing_breaks: bool,
    breaks: usize,
    line_has_content: bool,
    content_line_above: bool,
}

impl LinesBack {
    /// Count the bytes that come just before those counted already.
    fn take(&mut self, chunk: &[u8]) {
        for byte in chunk.iter().rev() {
            if !self.past_closing_breaks && matches!(byte, b'\r' | b'\n') {
                continue;
            }
            self.past_closing_breaks = true;
            if *byte == b'\n' {
                self.breaks += 1;
                self.content_line_above |= self.breaks > TRAILING_LINES_MAX && self.line_has_content;
                self.line_has_content = false;
            } else if byte.is_ascii() && !is_space(char::from(*byte)) {
                self.line_has_content = true;
            }
        }
    }

    /// Tell whether the whole lines counted reach as far up as asked.
    fn reaches(&self, reach: Reach) -> bool {
        match reach {
            Reach::LastLines => self.breaks >= TRAILING_LINES_MAX,
            Reach::ContentLineAbove => self.content_line_above,
        }
    }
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
