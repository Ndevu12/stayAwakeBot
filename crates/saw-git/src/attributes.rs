//! Carries a working tree's `.gitattributes` files, as data, into the one `info/attributes` file of
//! a repository saw owns, so a merge replayed there reads the attributes git would.

use std::path::Path;

use saw_platform::files::{Follow, read_regular};

const ATTRIBUTES_FILE: &str = ".gitattributes";
/// The most bytes read of one attributes file.
pub const MOST_ATTRIBUTES_BYTES: u64 = 1 << 20;
/// The attributes line that makes git write every file exactly as stored.
pub const WRITTEN_AS_STORED: &[u8] = b"* -text -eol -ident -filter -working-tree-encoding\n";

/// Read a regular file within a size, without following a link at its name. Takes the path and the
/// most bytes. Returns the bytes, or None when it is not such a file or cannot be read.
pub fn regular_file(path: &Path, limit: u64) -> Option<Vec<u8>> {
    read_regular(path, limit, Follow::NoLinks, None).ok()
}

/// Split bytes at each line ending, `\n`, `\r\n` or `\r`. Takes the bytes. Returns the lines.
fn byte_lines(data: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut at = 0;
    while at < data.len() {
        match data[at] {
            b'\n' => {
                lines.push(&data[start..at]);
                start = at + 1;
            }
            b'\r' => {
                lines.push(&data[start..at]);
                if data.get(at + 1) == Some(&b'\n') {
                    at += 1;
                }
                start = at + 1;
            }
            _ => {}
        }
        at += 1;
    }
    if start < data.len() {
        lines.push(&data[start..]);
    }
    lines
}

/// Trim ASCII white space from both ends of bytes. Takes the bytes. Returns the trimmed bytes.
fn trimmed(bytes: &[u8]) -> &[u8] {
    let space = |byte: &u8| matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let start = bytes.iter().position(|byte| !space(byte)).unwrap_or(bytes.len());
    let end = bytes.iter().rposition(|byte| !space(byte)).map_or(start, |at| at + 1);
    &bytes[start..end]
}

/// Rewrite one line of a folder's `.gitattributes` to match from the repository's root. Takes the
/// folder and the line. Returns the line, or None for one with no meaning outside the root file.
fn rooted(folder: &str, line: &[u8]) -> Option<Vec<u8>> {
    let stripped = trimmed(line);
    if stripped.is_empty() || stripped.starts_with(b"#") {
        return None;
    }
    if folder.is_empty() {
        return Some(stripped.to_vec());
    }
    if stripped.starts_with(b"[attr]") || stripped.starts_with(b"\"") {
        return None;
    }
    let (mut pattern, mut rest) = match stripped.iter().position(|byte| *byte == b' ') {
        Some(at) => (stripped[..at].to_vec(), stripped[at + 1..].to_vec()),
        None => (stripped.to_vec(), Vec::new()),
    };
    if let Some(at) = pattern.iter().position(|byte| *byte == b'\t') {
        let tail = pattern[at + 1..].to_vec();
        pattern.truncate(at);
        rest = if rest.is_empty() { tail } else { [tail, b" ".to_vec(), rest].concat() };
    }
    let base = folder.as_bytes();
    let unslashed_end = pattern.iter().rposition(|byte| *byte != b'/').map_or(0, |at| at + 1);
    let mut written = if pattern.starts_with(b"/") {
        [base, &pattern].concat()
    } else if pattern[..unslashed_end].contains(&b'/') {
        [base, b"/", &pattern].concat()
    } else {
        [base, b"/**/", &pattern].concat()
    };
    if !rest.is_empty() {
        written.push(b' ');
        written.extend(rest);
    }
    Some(written)
}

/// Build the one attributes file equivalent to a working tree's. Takes the working tree (None for a
/// bare repository), the tracked paths and the repository's own `info/attributes`. Returns its
/// bytes: the root file, then deeper files shallowest first, then `info/attributes`.
pub fn carried(worktree: Option<&Path>, tracked: &[String], info: Option<&[u8]>) -> Vec<u8> {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    if let Some(worktree) = worktree {
        let mut files: Vec<&String> = tracked.iter().filter(|path| *path == ATTRIBUTES_FILE || path.ends_with(&format!("/{ATTRIBUTES_FILE}"))).collect();
        files.sort_by(|one, other| (one.matches('/').count(), one).cmp(&(other.matches('/').count(), other)));
        for relative in files {
            let Some(data) = regular_file(&worktree.join(relative), MOST_ATTRIBUTES_BYTES) else { continue };
            let folder = relative[..relative.len() - ATTRIBUTES_FILE.len()].trim_end_matches('/');
            lines.extend(byte_lines(&data).into_iter().filter_map(|line| rooted(folder, line)));
        }
    }
    if let Some(info) = info {
        lines.extend(byte_lines(info).into_iter().map(trimmed).filter(|line| !line.is_empty()).map(<[u8]>::to_vec));
    }
    let mut written = lines.join(&b'\n');
    if !lines.is_empty() {
        written.push(b'\n');
    }
    written
}
