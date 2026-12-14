//! Python's rules for Windows paths held as text, `ntpath` and `PureWindowsPath` as CPython 3.14
//! has them, over code points with lone surrogates kept.

mod pure;

pub use pure::PureWindowsPath;

use crate::characters::lowercase_text;
use crate::encodings::surrogate_text::SurrogateText;

const BACKSLASH: u32 = '\\' as u32;
const SLASH: u32 = '/' as u32;
const COLON: u32 = ':' as u32;
const DOT: u32 = '.' as u32;

/// A path's drive, root and the rest, as `ntpath.splitroot` splits it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Split {
    pub drive: Vec<u32>,
    pub root: Vec<u32>,
    pub tail: Vec<u32>,
}

fn is_separator(point: u32) -> bool {
    point == BACKSLASH || point == SLASH
}

fn with_backslashes(path: &[u32]) -> Vec<u32> {
    path.iter().map(|point| if *point == SLASH { BACKSLASH } else { *point }).collect()
}

/// Lower a path as `str.lower` lowers it. Takes the path. Returns it lowered.
pub fn lowered(path: &[u32]) -> Vec<u32> {
    SurrogateText::from_code_points(path.to_vec()).view().map_runs(lowercase_text).code_points()
}

fn names_a_long_share(normal: &[u32]) -> bool {
    let wanted = ['\\', '\\', '?', '\\', 'U', 'N', 'C', '\\'];
    normal.len() >= wanted.len()
        && normal.iter().zip(wanted).all(|(point, ch)| char::from_u32(*point).is_some_and(|found| found.to_ascii_uppercase() == ch))
}

/// Split a path into its drive, root and the rest, as `ntpath.splitroot` does. Takes the path.
/// Returns the three parts, which join back into the path.
pub fn split_root(path: &[u32]) -> Split {
    let normal = with_backslashes(path);
    let split = |drive_end: usize, root_end: usize| Split {
        drive: path[..drive_end].to_vec(),
        root: path[drive_end..root_end].to_vec(),
        tail: path[root_end..].to_vec(),
    };
    let find_from = |start: usize| normal.iter().skip(start).position(|point| *point == BACKSLASH).map(|at| at + start);
    match normal.as_slice() {
        [BACKSLASH, BACKSLASH, ..] => {
            let start = if names_a_long_share(&normal) { 8 } else { 2 };
            match find_from(start).and_then(|first| find_from(first + 1)) {
                Some(second) => split(second, second + 1),
                None => split(path.len(), path.len()),
            }
        }
        [BACKSLASH, ..] => split(0, 1),
        [_, COLON, BACKSLASH, ..] => split(2, 3),
        [_, COLON, ..] => split(2, 2),
        _ => split(0, 0),
    }
}

/// Tell whether a path is absolute, as `ntpath.isabs` answers. Takes the path. Returns the answer.
pub fn is_absolute(path: &[u32]) -> bool {
    let head = with_backslashes(&path[..path.len().min(3)]);
    head.get(1..3) == Some(&[COLON, BACKSLASH][..]) || head.starts_with(&[BACKSLASH, BACKSLASH])
}

/// Join a path to a base, as `ntpath.join` joins two. Takes the base and the path. Returns them
/// joined.
pub fn join(base: &[u32], path: &[u32]) -> Vec<u32> {
    let Split { mut drive, mut root, mut tail } = split_root(base);
    let added = split_root(path);
    if !added.root.is_empty() {
        if !added.drive.is_empty() || drive.is_empty() {
            drive = added.drive;
        }
        (root, tail) = (added.root, added.tail);
    } else if !added.drive.is_empty() && added.drive != drive && lowered(&added.drive) != lowered(&drive) {
        (drive, root, tail) = (added.drive, added.root, added.tail);
    } else {
        if !added.drive.is_empty() {
            drive = added.drive;
        }
        if tail.last().is_some_and(|last| !is_separator(*last)) {
            tail.push(BACKSLASH);
        }
        tail.extend(added.tail);
    }
    let mut joined = drive;
    if !tail.is_empty() && root.is_empty() && joined.last().is_some_and(|last| *last != COLON && !is_separator(*last)) {
        joined.push(BACKSLASH);
    }
    joined.extend(root);
    joined.extend(tail);
    joined
}

/// Normalise a path, as `ntpath.normpath` does: slashes become backslashes, empty and `.` parts
/// go, and each `..` folds into the part before it. Takes the path. Returns it, `.` when nothing is
/// left.
pub fn normalised(path: &[u32]) -> Vec<u32> {
    let Split { drive, root, tail } = split_root(&with_backslashes(path));
    let mut parts: Vec<&[u32]> = tail.split(|point| *point == BACKSLASH).collect();
    let mut at = 0;
    while at < parts.len() {
        if parts[at].is_empty() || parts[at] == [DOT] {
            parts.remove(at);
        } else if parts[at] == [DOT, DOT] && at > 0 && parts[at - 1] != [DOT, DOT] {
            parts.drain(at - 1..=at);
            at -= 1;
        } else if parts[at] == [DOT, DOT] && at == 0 && !root.is_empty() {
            parts.remove(at);
        } else {
            at += 1;
        }
    }
    let mut normal = drive;
    normal.extend(root);
    if normal.is_empty() && parts.is_empty() {
        return vec![DOT];
    }
    normal.extend(parts.join(&BACKSLASH));
    normal
}

/// Tell whether a path's last part has an extension, as `ntpath.splitext` splits one. Takes the
/// path. Returns true when a dot follows a character other than a dot in the last part.
pub fn has_extension(path: &[u32]) -> bool {
    let name_start = path.iter().rposition(|point| is_separator(*point)).map_or(0, |separator| separator + 1);
    let name = &path[name_start..];
    match name.iter().rposition(|point| *point == DOT) {
        Some(dot) => name[..dot].iter().any(|point| *point != DOT),
        None => false,
    }
}

/// Name the folder part of a path, as `ntpath.dirname` does. Takes the path. Returns its drive and
/// root and everything before the last separator, trailing separators dropped.
pub fn folder_part(path: &[u32]) -> Vec<u32> {
    let Split { drive, root, tail } = split_root(path);
    let end = tail.iter().rposition(|point| is_separator(*point)).map_or(0, |separator| separator + 1);
    let kept = tail[..end].iter().rposition(|point| !is_separator(*point)).map_or(0, |last| last + 1);
    let mut folder = drive;
    folder.extend(root);
    folder.extend_from_slice(&tail[..kept]);
    folder
}

fn named_parts(tail: &[u32]) -> Vec<Vec<u32>> {
    tail.split(|point| *point == BACKSLASH).filter(|part| !part.is_empty() && *part != [DOT]).map(<[u32]>::to_vec).collect()
}

/// Find the longest path two paths share, as `ntpath.commonpath` does for two, case ignored.
/// Takes the paths. Returns it in the first path's case, or None where Python raises.
pub fn common_path(first: &[u32], second: &[u32]) -> Option<Vec<u32>> {
    let (one, other) = (split_root(&lowered(&with_backslashes(first))), split_root(&lowered(&with_backslashes(second))));
    if one.drive != other.drive || one.root != other.root {
        return None;
    }
    let Split { drive, root, tail } = split_root(&with_backslashes(first));
    let mut common = named_parts(&tail);
    let (one_parts, other_parts) = (named_parts(&one.tail), named_parts(&other.tail));
    let (least, most) = if one_parts <= other_parts { (one_parts, other_parts) } else { (other_parts, one_parts) };
    let shared = least.iter().zip(&most).take_while(|(part, next)| part == next).count();
    common.truncate(shared);
    let mut path = drive;
    path.extend(root);
    path.extend(common.join(&BACKSLASH));
    Some(path)
}
