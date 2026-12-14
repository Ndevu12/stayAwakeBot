//! Tells whether files on disk are the last commit's, and reads their committed bytes.

use std::fs;
use std::path::Path;

use saw_git::blob_ids::blob_ids;
use saw_platform::files::path_of_text;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::history::History;
use super::questions::READ_AT_MOST;

impl History<'_> {
    /// Tell whether every file is in the last commit exactly, counting Windows line endings as
    /// plain ones. Takes the paths. Returns the answer.
    pub(super) fn is_committed(&mut self, paths: &[SurrogateText]) -> bool {
        if !self.is_whole() {
            return false;
        }
        let unknown: Vec<SurrogateText> = paths.iter().filter(|path| !self.committed.contains_key(*path)).cloned().collect();
        if !unknown.is_empty() {
            let fed: String = unknown.iter().map(|path| format!("HEAD:{}\n", self.in_tree(path))).collect();
            let said = self.asked.object_sizes(&fed);
            let rows: Vec<String> = said.as_deref().unwrap_or_default().lines().map(str::to_string).collect();
            for (at, path) in unknown.iter().enumerate() {
                let head: Vec<&str> = if said.is_some() && rows.len() == unknown.len() { rows[at].split(' ').collect() } else { Vec::new() };
                if head.len() == 3 && head[1] == "blob" && !head[2].is_empty() && head[2].bytes().all(|byte| byte.is_ascii_digit()) {
                    if let Ok(size) = head[2].parse() {
                        self.heads.insert(path.clone(), (head[0].to_string(), size));
                    }
                }
                let committed = match self.heads.get(path).cloned() {
                    Some((blob, _)) => self.is_bare() || self.standing_bytes(path, &blob).is_some(),
                    None => false,
                };
                self.committed.insert(path.clone(), committed);
                if !committed {
                    self.uncommitted.insert(path.clone());
                }
            }
        }
        paths.iter().all(|path| self.committed.get(path).copied().unwrap_or(false))
    }

    /// Read a committed file's bytes: from the repository in a bare one, from disk in a checkout.
    /// Takes the path. Returns the bytes, or None for a file that is no longer the committed blob.
    pub(super) fn committed_bytes(&mut self, path: &SurrogateText) -> Option<Vec<u8>> {
        let (blob, size) = self.heads.get(path).cloned()?;
        if size > READ_AT_MOST {
            return None;
        }
        if self.is_bare() { self.blob(&blob, size) } else { self.standing_bytes(path, &blob) }
    }

    /// Name a path the way a commit's tree is asked for it on git's input, which main writes with
    /// each lone surrogate as `?`. Takes the path. Returns `./path` in a checkout, the path itself in
    /// a bare repository.
    pub(super) fn in_tree(&mut self, path: &SurrogateText) -> String {
        let written: String = path.view().points().map(|point| char::from_u32(point).unwrap_or('?')).collect();
        if self.is_bare() { written } else { format!("./{written}") }
    }

    /// Read a file on disk that is the committed blob: a regular file inside the repository folder
    /// whose bytes, or its bytes with Windows line endings made plain, have the blob's id. Takes the
    /// path and the blob's id. Returns those bytes, or None.
    fn standing_bytes(&mut self, path: &SurrogateText, committed: &str) -> Option<Vec<u8>> {
        let place = self.repo.join(path_of_text(path)?);
        let found = fs::symlink_metadata(&place).ok()?;
        if !found.file_type().is_file() || !inside(self.repo, &place) || found.len() > READ_AT_MOST || !matches!(committed.len(), 40 | 64) {
            return None;
        }
        let data = fs::read(&place).ok()?;
        let plain = plain_line_endings(&data);
        for content in [data, plain] {
            let id = blob_ids(self.access.git, self.access.pass, self.repo, &[&content])?;
            if id.first().map(String::as_str) == Some(committed) {
                return Some(content);
            }
        }
        None
    }
}

/// Tell whether a path resolves inside a folder. Takes the folder and the path. Returns the answer.
fn inside(folder: &Path, path: &Path) -> bool {
    match (fs::canonicalize(folder), fs::canonicalize(path)) {
        (Ok(folder), Ok(path)) => path != folder && path.starts_with(&folder),
        _ => false,
    }
}

/// Replace every Windows line ending with a plain one. Takes the bytes. Returns the result.
fn plain_line_endings(data: &[u8]) -> Vec<u8> {
    let mut plain = Vec::with_capacity(data.len());
    let mut at = 0;
    while at < data.len() {
        if data[at] == b'\r' && data.get(at + 1) == Some(&b'\n') {
            at += 1;
            continue;
        }
        plain.push(data[at]);
        at += 1;
    }
    plain
}
