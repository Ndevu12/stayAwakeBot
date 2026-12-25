//! Python's rules for POSIX paths held as text, `posixpath` and `PurePosixPath`, over code points
//! so a lone surrogate a file name or a document carried is kept.

const SLASH: u32 = '/' as u32;
const DOT: u32 = '.' as u32;

/// Write text as code points. Takes the text. Returns its code points.
pub fn code_points(text: &str) -> Vec<u32> {
    text.chars().map(u32::from).collect()
}

/// Tell whether a path is absolute, as `posixpath.isabs` answers. Takes the path. Returns the answer.
pub fn is_absolute(path: &[u32]) -> bool {
    path.first() == Some(&SLASH)
}

/// Join a path to a base, as `posixpath.join` joins two. Takes the base and the path. Returns the
/// path itself when it is absolute, else the two joined by one slash.
pub fn join(base: &[u32], path: &[u32]) -> Vec<u32> {
    if is_absolute(path) {
        return path.to_vec();
    }
    let mut joined = Vec::with_capacity(base.len() + path.len() + 1);
    joined.extend_from_slice(base);
    if !base.is_empty() && base.last() != Some(&SLASH) {
        joined.push(SLASH);
    }
    joined.extend_from_slice(path);
    joined
}

/// Normalise a path, as `posixpath.normpath` does: drop empty and `.` parts and fold each `..` into
/// the part before it. Takes the path. Returns it, `.` when nothing is left.
pub fn normalised(path: &[u32]) -> Vec<u32> {
    if path.is_empty() {
        return vec![DOT];
    }
    let leading = match path {
        [SLASH, SLASH, SLASH, ..] => 1,
        [SLASH, SLASH, ..] => 2,
        [SLASH, ..] => 1,
        _ => 0,
    };
    let mut kept: Vec<&[u32]> = Vec::new();
    for part in path.split(|point| *point == SLASH) {
        if part.is_empty() || part == [DOT] {
            continue;
        }
        if part != [DOT, DOT] || (leading == 0 && kept.is_empty()) || kept.last() == Some(&&[DOT, DOT][..]) {
            kept.push(part);
        } else {
            kept.pop();
        }
    }
    let mut normal = vec![SLASH; leading];
    normal.extend(kept.join(&SLASH));
    if normal.is_empty() { vec![DOT] } else { normal }
}

/// Make a path absolute, as `posixpath.abspath` does. Takes the path and the working folder.
/// Returns the path normalised, joined to the working folder first when it is relative.
pub fn absolute(path: &[u32], working_folder: &[u32]) -> Vec<u32> {
    if is_absolute(path) { normalised(path) } else { normalised(&join(working_folder, path)) }
}

/// Tell whether a path's last part has an extension, as `posixpath.splitext` splits one. Takes the
/// path. Returns true when a dot follows a character other than a dot in the last part.
pub fn has_extension(path: &[u32]) -> bool {
    let name_start = path.iter().rposition(|point| *point == SLASH).map_or(0, |slash| slash + 1);
    let name = &path[name_start..];
    match name.iter().rposition(|point| *point == DOT) {
        Some(dot) => name[..dot].iter().any(|point| *point != DOT),
        None => false,
    }
}

/// Name the folder part of a path, as `posixpath.dirname` does. Takes the path. Returns everything
/// before the last slash, trailing slashes dropped unless only slashes are left.
pub fn folder_part(path: &[u32]) -> Vec<u32> {
    let end = path.iter().rposition(|point| *point == SLASH).map_or(0, |slash| slash + 1);
    let head = &path[..end];
    if head.iter().all(|point| *point == SLASH) {
        return head.to_vec();
    }
    let kept = head.iter().rposition(|point| *point != SLASH).map_or(0, |last| last + 1);
    head[..kept].to_vec()
}

/// Find the longest path two paths share, as `posixpath.commonpath` does for two. Takes the paths.
/// Returns it, or None when one is absolute and the other is not, where Python raises.
pub fn common_path(first: &[u32], second: &[u32]) -> Option<Vec<u32>> {
    if is_absolute(first) != is_absolute(second) {
        return None;
    }
    let named = |path: &'_ [u32]| -> Vec<Vec<u32>> { path.split(|point| *point == SLASH).filter(|part| !part.is_empty() && *part != [DOT]).map(<[u32]>::to_vec).collect() };
    let (first_parts, second_parts) = (named(first), named(second));
    let shared = first_parts.iter().zip(&second_parts).take_while(|(one, other)| one == other).count();
    let mut common = if is_absolute(first) { vec![SLASH] } else { Vec::new() };
    common.extend(first_parts[..shared].join(&SLASH));
    Some(common)
}

/// A path read as `PurePosixPath` reads it: its root and its named parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurePosixPath {
    leading_slashes: usize,
    parts: Vec<Vec<u32>>,
}

impl PurePosixPath {
    /// Read a path. Takes its text. Returns it with empty and `.` parts dropped.
    pub fn new(path: &[u32]) -> PurePosixPath {
        let leading_slashes = match path {
            [SLASH, SLASH, SLASH, ..] => 1,
            [SLASH, SLASH, ..] => 2,
            [SLASH, ..] => 1,
            _ => 0,
        };
        let parts = path.split(|point| *point == SLASH).filter(|part| !part.is_empty() && *part != [DOT]).map(<[u32]>::to_vec).collect();
        PurePosixPath { leading_slashes, parts }
    }

    /// Return the named parts, the root left out. Returns them.
    pub fn parts(&self) -> &[Vec<u32>] {
        &self.parts
    }

    /// Keep the root and the first parts. Takes how many parts to keep. Returns the shorter path.
    pub fn first_parts(&self, count: usize) -> PurePosixPath {
        PurePosixPath { leading_slashes: self.leading_slashes, parts: self.parts[..count.min(self.parts.len())].to_vec() }
    }

    /// Write the path as `str` writes it. Returns its text, `.` for an empty relative path.
    pub fn text(&self) -> Vec<u32> {
        let mut text = vec![SLASH; self.leading_slashes];
        text.extend(self.parts.join(&SLASH));
        if text.is_empty() { vec![DOT] } else { text }
    }

    /// Write the path with `/` between its parts, as `as_posix` writes it. Returns its text.
    pub fn posix_text(&self) -> Vec<u32> {
        self.text()
    }

    /// Find this path relative to a base, as `relative_to` does. Takes the base. Returns the rest
    /// of the path, or None when the base is neither the path nor a folder above it.
    pub fn relative_to(&self, base: &PurePosixPath) -> Option<PurePosixPath> {
        let inside = self.leading_slashes == base.leading_slashes && self.parts.starts_with(&base.parts);
        inside.then(|| PurePosixPath { leading_slashes: 0, parts: self.parts[base.parts.len()..].to_vec() })
    }
}
