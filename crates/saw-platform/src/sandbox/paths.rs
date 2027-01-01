//! Resolves and names the paths saw keeps its own things at.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf, is_separator};

use saw_utils::encodings::surrogate_text::SurrogateText;
use sha2::{Digest, Sha256};

use crate::os_text::{os_string_of_text, os_text};

/// Drop `.` parts and doubled separators from a path as `pathlib` does, keeping a start of exactly
/// two separators. Takes the path. Returns it, `.` for an empty one.
pub fn tidy(path: PathBuf) -> PathBuf {
    let keeps_both = starts_with_two_separators(&path);
    let mut out = if keeps_both { PathBuf::from("//") } else { PathBuf::new() };
    for part in path.components() {
        if part == Component::RootDir && keeps_both {
            continue;
        }
        if part != Component::CurDir || out.as_os_str().is_empty() && path.components().count() == 1 {
            out.push(part.as_os_str());
        }
    }
    if out.as_os_str().is_empty() { PathBuf::from(".") } else { out }
}

/// Tell whether a path is a whole one with only the separator after its drive missing.
pub fn lost_its_root(written: &Path, whole: &Path) -> bool {
    let has_a_drive = matches!(whole.components().next(), Some(Component::Prefix(_)));
    has_a_drive && whole.has_root() && written.components().eq(whole.components().filter(|part| *part != Component::RootDir))
}

/// Tell whether a path starts with exactly two separators, a start `pathlib` keeps. Takes the path.
/// Returns the answer.
#[cfg(unix)]
fn starts_with_two_separators(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    bytes.starts_with(b"//") && !bytes.starts_with(b"///")
}

/// Tell whether a path starts with exactly two separators, a start `pathlib` keeps. Takes the path.
/// Returns no.
#[cfg(not(unix))]
fn starts_with_two_separators(_path: &Path) -> bool {
    false
}

#[cfg(unix)]
fn path_bytes(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str().as_bytes().to_vec()
}

/// Give a Windows path's bytes. Takes the path. Returns its UTF-8 bytes, with each lone surrogate
/// written in the same three-byte form.
#[cfg(windows)]
fn path_bytes(path: &Path) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;
    let mut bytes = Vec::new();
    for unit in char::decode_utf16(path.as_os_str().encode_wide()) {
        match unit {
            Ok(character) => bytes.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes()),
            Err(lone) => {
                let surrogate = lone.unpaired_surrogate();
                bytes.extend_from_slice(&[
                    0xE0 | (surrogate >> 12) as u8,
                    0x80 | ((surrogate >> 6) & 0x3F) as u8,
                    0x80 | (surrogate & 0x3F) as u8,
                ]);
            }
        }
    }
    bytes
}

/// Name a path by the first half of its SHA-256. Takes the path. Returns the name.
pub fn key_of(path: &Path) -> String {
    let digest = Sha256::digest(path_bytes(path));
    digest.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

/// Resolve a path as Python's `os.path.realpath` does without `strict`. Takes the path. Returns it
/// with every link that exists followed and the rest kept as written.
pub fn real_path(path: &Path) -> PathBuf {
    let path = from_the_current_folder(path);
    let mut seen: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();
    let (resolved, _) = join_real(PathBuf::new(), &path, &mut seen);
    let absolute = if resolved.is_absolute() {
        resolved
    } else {
        std::env::current_dir().map(|cwd| cwd.join(&resolved)).unwrap_or(resolved)
    };
    normalized(&absolute)
}

/// Resolve a path as Python's `os.path.realpath` does, or keep it as `pathlib` writes it where
/// `realpath` raises: a path holding a NUL byte, or a relative path while the current folder cannot
/// be found. Takes the path. Returns the resolved or written path.
pub fn real_path_or_as_written(path: &Path) -> PathBuf {
    let unresolvable = path_bytes(path).contains(&0) || (path.is_relative() && std::env::current_dir().is_err());
    if unresolvable { tidy(path.to_path_buf()) } else { real_path(path) }
}

/// Make a Windows path absolute as `ntpath.abspath` does: from the current folder of its own drive,
/// with its `.` and `..` parts applied to the path as written. Takes the path. Returns it absolute,
/// else as given.
#[cfg(windows)]
fn from_the_current_folder(path: &Path) -> Cow<'_, Path> {
    std::path::absolute(path).map(Cow::Owned).unwrap_or(Cow::Borrowed(path))
}

/// Leave a Unix path as given. Takes the path. Returns it.
#[cfg(unix)]
fn from_the_current_folder(path: &Path) -> Cow<'_, Path> {
    Cow::Borrowed(path)
}

/// Drop `.` and `..` parts as `os.path.normpath` does. Takes the path. Returns it with its drive,
/// share and root, or from the root when it has none.
pub(crate) fn normalized(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    let mut out: Vec<OsString> = Vec::new();
    for part in path.components() {
        match part {
            Component::Prefix(_) | Component::RootDir => result.push(part.as_os_str()),
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => out.push(name.to_os_string()),
            Component::CurDir => {}
        }
    }
    if !result.has_root() {
        result.push(std::path::MAIN_SEPARATOR_STR);
    }
    for part in out {
        result.push(part);
    }
    result
}

/// Give the drive, share and root a path starts from. Takes the path. Returns them, or an empty
/// path for a relative one.
fn anchor_of(path: &Path) -> PathBuf {
    path.components().take_while(|part| matches!(part, Component::Prefix(_) | Component::RootDir)).collect()
}

fn join_real(mut path: PathBuf, rest: &Path, seen: &mut HashMap<PathBuf, Option<PathBuf>>) -> (PathBuf, bool) {
    let anchor = anchor_of(rest);
    if !anchor.as_os_str().is_empty() {
        path.push(anchor);
    }
    let parts: Vec<Component> = rest
        .components()
        .filter(|c| !matches!(c, Component::Prefix(_) | Component::RootDir | Component::CurDir))
        .collect();
    for (index, part) in parts.iter().enumerate() {
        let name = part.as_os_str();
        if *part == Component::ParentDir {
            if path.as_os_str().is_empty() {
                path = PathBuf::from("..");
            } else if path.file_name().is_none() || path.ends_with("..") {
                path.push("..");
            } else {
                path.pop();
                if path.as_os_str().is_empty() {
                    path = PathBuf::new();
                }
            }
            continue;
        }
        let candidate = path.join(name);
        let is_link = std::fs::symlink_metadata(&candidate).is_ok_and(|m| m.file_type().is_symlink());
        if !is_link {
            path = candidate;
            continue;
        }
        let remaining: PathBuf = parts[index + 1..].iter().map(|c| c.as_os_str()).collect();
        if let Some(known) = seen.get(&candidate) {
            match known {
                Some(resolved) => {
                    path = resolved.clone();
                    continue;
                }
                None => return (candidate.join(remaining), false),
            }
        }
        seen.insert(candidate.clone(), None);
        let target = std::fs::read_link(&candidate).unwrap_or_default();
        let (resolved, ok) = join_real(path.clone(), &target, seen);
        if !ok {
            return (resolved.join(remaining), false);
        }
        seen.insert(candidate, Some(resolved.clone()));
        path = resolved;
    }
    (path, true)
}

/// Expand a leading `~` or `~user` as Python's `expanduser` does. Takes the path and the home to
/// use for a bare `~`. Returns the path.
pub fn expand_user(given: &str, home: &Path) -> PathBuf {
    let Some(rest) = given.strip_prefix('~') else { return PathBuf::from(given) };
    let (user, tail) = rest.split_at(rest.find(is_separator).unwrap_or(rest.len()));
    let found = if user.is_empty() { Some(home.to_path_buf()) } else { crate::account::home_of_user(user) };
    let Some(found) = found else { return PathBuf::from(given) };
    let Some(found_text) = found.to_str() else { return found.join(tail.trim_start_matches(is_separator)) };
    let expanded = format!("{}{tail}", found_text.trim_end_matches('/'));
    PathBuf::from(if expanded.is_empty() { "/".to_string() } else { expanded })
}

/// Expand a leading `~` or `~user` in a path the operating system holds, as Python's `expanduser`
/// does with the text it holds for that path. Takes the path and the home to use for a bare `~`.
/// Returns the path.
pub fn expand_user_path(given: &Path, home: &Path) -> PathBuf {
    match given.to_str() {
        Some(text) => expand_user(text, home),
        None => expand_user_path_with(given, home, &crate::account::home_of_user_named),
    }
}

/// Expand a leading `~` or `~user` in a path the operating system holds, as Python's `expanduser`
/// does with the text it holds for that path. Takes the path, the home to use for a bare `~` and the
/// lookup of a user's home by the user's name in the operating system's form. Returns the path.
pub fn expand_user_path_with(given: &Path, home: &Path, home_of_user: &dyn Fn(&OsStr) -> Option<PathBuf>) -> PathBuf {
    let points = os_text(given.as_os_str()).code_points();
    if points.first() != Some(&u32::from('~')) {
        return given.to_path_buf();
    }
    let user_end = points.iter().position(|point| char::from_u32(*point).is_some_and(is_separator)).unwrap_or(points.len());
    let user = SurrogateText::from_code_points(points[1..user_end].to_vec());
    let found = if user.view().is_empty() { Some(home.to_path_buf()) } else { os_string_of_text(&user).and_then(|name| home_of_user(&name)) };
    let Some(found) = found else { return given.to_path_buf() };
    let mut expanded = os_text(found.as_os_str()).code_points();
    while expanded.last() == Some(&u32::from('/')) {
        expanded.pop();
    }
    expanded.extend_from_slice(&points[user_end..]);
    if expanded.is_empty() {
        expanded.push(u32::from('/'));
    }
    os_string_of_text(&SurrogateText::from_code_points(expanded)).map_or_else(|| given.to_path_buf(), PathBuf::from)
}
