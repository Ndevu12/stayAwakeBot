//! Names a file or a folder by every entry under it, with each one's size and modification time:
//! the same name for a path that has not changed.

use std::fs::{self, Metadata};
use std::path::Path;
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};

use saw_platform::sandbox::paths::expand_user;

/// Name every path together, in order, none when any one of them cannot be named.
pub(super) fn files_identity(paths: &[String], home: &Path) -> Option<Vec<u8>> {
    let parts = paths.iter().map(|path| tree_identity(path, home)).collect::<Option<Vec<_>>>()?;
    match parts.as_slice() {
        [] => None,
        [only] => Some(only.clone()),
        _ => Some(digest(&parts)),
    }
}

/// Name a file or a folder, none for a link, another kind of file, or a tree not read whole.
fn tree_identity(path: &str, home: &Path) -> Option<Vec<u8>> {
    if path.is_empty() {
        return None;
    }
    let root = std::path::absolute(expand_user(path, home)).ok()?;
    let info = fs::symlink_metadata(&root).ok()?;
    if info.is_file() {
        return Some(digest(&[file_row(&root, &root, &info)?]));
    }
    if !info.is_dir() {
        return None;
    }
    let mut rows = vec![dir_row(&root, &root, &info)?];
    rows_under(&root, &root, &mut rows)?;
    rows.sort();
    Some(digest(&rows))
}

/// Add a row for every entry under a folder, none when one cannot be read or is a link.
fn rows_under(root: &Path, folder: &Path, rows: &mut Vec<Vec<u8>>) -> Option<()> {
    for entry in fs::read_dir(folder).ok()? {
        let path = entry.ok()?.path();
        let info = fs::symlink_metadata(&path).ok()?;
        if info.is_dir() {
            rows.push(dir_row(root, &path, &info)?);
            rows_under(root, &path, rows)?;
        } else if info.is_file() {
            rows.push(file_row(root, &path, &info)?);
        } else {
            return None;
        }
    }
    Some(())
}

fn file_row(root: &Path, path: &Path, info: &Metadata) -> Option<Vec<u8>> {
    Some(row(&[b"file", &relative(root, path), info.len().to_string().as_bytes(), modified(info)?.as_bytes()]))
}

fn dir_row(root: &Path, path: &Path, info: &Metadata) -> Option<Vec<u8>> {
    Some(row(&[b"dir", &relative(root, path), modified(info)?.as_bytes()]))
}

fn row(fields: &[&[u8]]) -> Vec<u8> {
    fields.join(&b'\0')
}

fn relative(root: &Path, path: &Path) -> Vec<u8> {
    path.strip_prefix(root).map_or_else(|_| path.as_os_str(), Path::as_os_str).as_encoded_bytes().to_vec()
}

/// Read when a file last changed, in nanoseconds either side of the epoch, none when unknown.
fn modified(info: &Metadata) -> Option<String> {
    match info.modified().ok()?.duration_since(UNIX_EPOCH) {
        Ok(after) => Some(after.as_nanos().to_string()),
        Err(before) => Some(format!("-{}", before.duration().as_nanos())),
    }
}

fn digest(rows: &[Vec<u8>]) -> Vec<u8> {
    let mut digest = Sha256::new();
    for row in rows {
        digest.update(row);
        digest.update(b"\0");
    }
    digest.finalize().to_vec()
}
