//! Walks a folder before its content scan: counts its files, and names each part of it the scan
//! would not read in full or must not open.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use saw_detect::extensions::extension_of;
use saw_engine::examiner::content::{BINARY_SNIFF_BYTES, content_was_read};

pub const UNREAD_ARCHIVE: &str = "archives and binaries are not opened";
pub const UNREAD_PARTIAL: &str = "a file could not be read";
pub const UNREAD_DIR: &str = "a folder could not be listed";
pub const UNREAD_EXCLUDED: &str = "a .git folder is checked by `saw scan`, not here";
pub const UNREAD_ESCAPING: &str = "a symlink points outside the folder";
pub const UNREAD_SPECIAL: &str = "a device or pipe must not be opened";

/// The folder name the walk leaves out at every depth.
pub const LEFT_OUT: &str = ".git";

/// What the walk of a folder found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Survey {
    /// How many files it holds, None past the most a scan takes.
    pub files: Option<usize>,
    /// Whether every file was read in full and every folder listed.
    pub complete: bool,
    /// Whether the scan may open every file.
    pub scannable: bool,
    /// What was not read in full, each named once, in the order first met.
    pub unread: Vec<&'static str>,
}

impl Survey {
    fn note(&mut self, unread: &'static str) {
        self.complete = false;
        if !self.unread.contains(&unread) {
            self.unread.push(unread);
        }
    }
}

/// How the content scan covers one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Coverage {
    Full,
    Partial,
    Special,
    Opaque,
}

/// Walk a folder top down, leaving each folder link unfollowed, the way the content scan walks it,
/// and classify every file. Takes the folder and the most files a scan takes. Returns what it found.
pub fn survey(root: &Path, most_files: usize) -> Survey {
    let root_resolved = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut found = Survey { files: Some(0), complete: true, scannable: true, unread: Vec::new() };
    let mut count = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(folder) = stack.pop() {
        let Some((folders, files)) = listed(&folder) else {
            found.note(UNREAD_DIR);
            continue;
        };
        let mut kept = Vec::new();
        for name in folders {
            let path = folder.join(&name);
            if name == LEFT_OUT {
                found.note(UNREAD_EXCLUDED);
                continue;
            }
            if escapes_root(&path, &root_resolved) {
                found.note(UNREAD_ESCAPING);
            }
            kept.push(path);
        }
        for name in files {
            count += 1;
            if count > most_files {
                found.files = None;
                return found;
            }
            match coverage(&folder.join(name)) {
                Coverage::Full => {}
                Coverage::Special => {
                    found.scannable = false;
                    found.note(UNREAD_SPECIAL);
                }
                Coverage::Opaque => found.note(UNREAD_ARCHIVE),
                Coverage::Partial => found.note(UNREAD_PARTIAL),
            }
        }
        stack.extend(kept.into_iter().rev().filter(|path| !is_link(path)));
    }
    found.files = Some(count);
    found
}

/// List a folder's entries, folders apart from the rest, a link to a folder counted a folder. Takes
/// the folder. Returns the folder names and the other names in the order listed, or None when the
/// folder could not be listed in full.
fn listed(folder: &Path) -> Option<(Vec<std::ffi::OsString>, Vec<std::ffi::OsString>)> {
    let (mut folders, mut files) = (Vec::new(), Vec::new());
    for entry in fs::read_dir(folder).ok()? {
        let entry = entry.ok()?;
        let is_folder = match entry.file_type() {
            Ok(kind) if kind.is_symlink() => fs::metadata(entry.path()).is_ok_and(|target| target.is_dir()),
            Ok(kind) => kind.is_dir(),
            Err(_) => false,
        };
        if is_folder { folders.push(entry.file_name()) } else { files.push(entry.file_name()) }
    }
    Some((folders, files))
}

fn is_link(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink())
}

/// Tell whether a folder link points outside the folder walked. Takes the link and the walked
/// folder's resolved path. Returns the answer, true for a link that cannot be resolved.
fn escapes_root(path: &Path, root_resolved: &Path) -> bool {
    if !is_link(path) {
        return false;
    }
    fs::canonicalize(path).map_or(true, |target: PathBuf| !target.starts_with(root_resolved))
}

/// Classify how the content scan covers one file, reading its status before opening it. Takes the
/// file. Returns full for a file read whole or with nothing behind it, partial for one that cannot
/// be read, special for one that must not be opened, and opaque for a binary the scan does not read.
fn coverage(path: &Path) -> Coverage {
    let status = match fs::metadata(path) {
        Ok(status) => status,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Coverage::Full,
        Err(_) => return Coverage::Partial,
    };
    if !status.is_file() {
        return Coverage::Special;
    }
    let mut head = Vec::new();
    if File::open(path).and_then(|file| file.take(BINARY_SNIFF_BYTES as u64).read_to_end(&mut head)).is_err() {
        return Coverage::Partial;
    }
    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    if !content_was_read(&extension_of(&name), &head) {
        return Coverage::Opaque;
    }
    if is_link(path) && File::open(path).and_then(|mut file| file.read(&mut [0u8; 1])).is_err() {
        return Coverage::Partial;
    }
    Coverage::Full
}
