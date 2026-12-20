//! Copies the files an update brings out of git into folders saw scans: the bytes that land in
//! the folder, laid out with no two names sharing a file.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::scratch::Scratch;
use sha2::{Digest, Sha256};

use super::as_written::bytes_as_written;
use super::stored::{file_entries, read_blobs};
use crate::attributes::regular_file;
use crate::Git;
use saw_utils::encodings::hex::lower_hex;

const LARGEST_BATCHED_BLOB: u64 = 16 << 20;

/// The folders files were copied into with the names each holds, the names that could not be
/// copied, and each written name's sha256 when copied as written.
#[derive(Debug, Default)]
pub struct BlobCopies {
    pub folders: Vec<(PathBuf, Vec<Vec<u8>>)>,
    pub not_copied: Vec<Vec<u8>>,
    pub digests: Vec<(Vec<u8>, String)>,
}

/// Copy out each path's file in the form a move to `commit` writes into `repo`, the stored blob too
/// where the two differ, and each further named blob. `holding` holds the commit in `store`.
pub fn copy_out_as_written(git: &Git, scratch: &Scratch, repo: &Path, holding: &Path, store: &Path, commit: &str, paths: &[Vec<u8>], purpose: &str, beside: &[(Vec<u8>, String)]) -> BlobCopies {
    let Some(recorded) = file_entries(git, holding, commit) else {
        return BlobCopies { not_copied: paths.iter().chain(beside.iter().map(|(rel, _)| rel)).cloned().collect(), ..BlobCopies::default() };
    };
    let wanted: Vec<&Vec<u8>> = paths.iter().filter(|rel| recorded.contains_key(*rel)).collect();
    let written = bytes_as_written(git, scratch, repo, commit, &wanted.iter().map(|rel| (*rel).clone()).collect::<Vec<_>>(), store).unwrap_or_default();
    let ids: Vec<String> = wanted.iter().map(|rel| recorded[*rel].clone()).chain(beside.iter().map(|(_, oid)| oid.clone())).collect();
    let stored = read_blobs(git, holding, &ids);
    let mut files: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
    for rel in &wanted {
        let landing = written.get(*rel).cloned();
        let blob = stored.get(&recorded[*rel]);
        files.push(((*rel).clone(), landing.clone()));
        if let (Some(landing), Some(blob)) = (&landing, blob)
            && blob != landing
        {
            files.push(((*rel).clone(), Some(blob.clone())));
        }
    }
    files.extend(beside.iter().map(|(rel, oid)| (rel.clone(), stored.get(oid).cloned())));
    let digests = recorded.keys().filter_map(|name| written.get(name).map(|data| (name.clone(), hex_sha256(data)))).collect();
    in_folders(scratch, files, purpose, digests)
}

/// Copy out each path's file in the form a commit stores it.
pub fn copy_out(git: &Git, scratch: &Scratch, repo: &Path, commit: &str, paths: &[Vec<u8>], purpose: &str) -> BlobCopies {
    let Some(recorded) = file_entries(git, repo, commit) else { return BlobCopies { not_copied: paths.to_vec(), ..BlobCopies::default() } };
    let wanted: Vec<&Vec<u8>> = paths.iter().filter(|rel| recorded.contains_key(*rel)).collect();
    let stored = read_blobs(git, repo, &wanted.iter().map(|rel| recorded[*rel].clone()).collect::<Vec<_>>());
    in_folders(scratch, wanted.iter().map(|rel| ((*rel).clone(), stored.get(&recorded[*rel]).cloned())).collect(), purpose, Vec::new())
}

/// Copy out each path's regular file from a working tree, leaving out what is not one inside it.
pub fn copy_out_files(scratch: &Scratch, top: &Path, paths: &[Vec<u8>], purpose: &str) -> BlobCopies {
    let root = saw_platform::sandbox::paths::real_path(top);
    let mut files = Vec::new();
    for rel in paths {
        let Some(name) = native(rel) else { continue };
        let at = top.join(&name);
        let resolved = saw_platform::sandbox::paths::real_path(&at);
        if resolved == root || !resolved.starts_with(&root) {
            continue;
        }
        if let Some(data) = regular_file(&at, LARGEST_BATCHED_BLOB) {
            files.push((rel.clone(), Some(data)));
        }
    }
    in_folders(scratch, files, purpose, Vec::new())
}

/// Spell a name in the form of a path of this system, None for one it cannot spell.
pub fn native(name: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(name)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(name).ok().map(PathBuf::from)
    }
}

/// Write the sha256 of some bytes in lower-case hex.
pub fn hex_sha256(data: &[u8]) -> String {
    lower_hex(&Sha256::digest(data))
}

/// Write the files into folders. The first holds every name it can. Each further one holds names
/// that would share a file in the folders before it, and every first-folder file still free there.
fn in_folders(scratch: &Scratch, files: Vec<(Vec<u8>, Option<Vec<u8>>)>, purpose: &str, digests: Vec<(Vec<u8>, String)>) -> BlobCopies {
    let mut not_copied: Vec<Vec<u8>> = files.iter().filter(|(_, data)| data.is_none()).map(|(rel, _)| rel.clone()).collect();
    let mut waiting: Vec<(Vec<u8>, Vec<u8>)> = files.into_iter().filter_map(|(rel, data)| data.map(|data| (rel, data))).collect();
    let mut folders: Vec<(PathBuf, Vec<Vec<u8>>)> = Vec::new();
    let mut shared: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    while !waiting.is_empty() {
        let Ok(folder) = scratch.new_dir(purpose, None) else {
            not_copied.extend(waiting.drain(..).map(|(rel, _)| rel));
            break;
        };
        let (mut placed, in_use) = fill(&folder, waiting, &mut not_copied);
        waiting = in_use;
        if placed.is_empty() {
            let _ = fs::remove_dir_all(&folder);
            continue;
        }
        if folders.is_empty() {
            shared = placed.clone();
        } else {
            placed.extend(fill(&folder, shared.clone(), &mut Vec::new()).0);
        }
        folders.push((folder, placed.into_iter().map(|(rel, _)| rel).collect()));
    }
    let mut unique: Vec<Vec<u8>> = Vec::new();
    for rel in not_copied {
        if !unique.contains(&rel) {
            unique.push(rel);
        }
    }
    BlobCopies { folders, not_copied: unique, digests }
}

/// Where one file went: written, its name taken, or no file can be there.
#[derive(PartialEq)]
enum Placing {
    Placed,
    NameInUse,
    CannotHoldAFile,
}

type Files = Vec<(Vec<u8>, Vec<u8>)>;

/// Write files into a folder, the names that cannot hold a file added to `not_copied`. Gives the
/// files written and the files whose name was in use.
fn fill(folder: &Path, files: Files, not_copied: &mut Vec<Vec<u8>>) -> (Files, Files) {
    let (mut placed, mut in_use) = (Vec::new(), Vec::new());
    for (rel, data) in files {
        match place(folder, &rel, &data) {
            Placing::Placed => placed.push((rel, data)),
            Placing::NameInUse => in_use.push((rel, data)),
            Placing::CannotHoldAFile => not_copied.push(rel),
        }
    }
    (placed, in_use)
}

/// Write one file at its name in a folder.
fn place(folder: &Path, rel: &[u8], data: &[u8]) -> Placing {
    if cfg!(windows) && !windows_can_hold(rel) {
        return Placing::CannotHoldAFile;
    }
    let Some(name) = native(rel) else { return Placing::CannotHoldAFile };
    let destination = folder.join(name);
    let free = free(&destination);
    if free != Placing::Placed {
        return free;
    }
    if let Some(parent) = destination.parent()
        && let Err(error) = fs::create_dir_all(parent)
    {
        return if matches!(error.kind(), ErrorKind::NotADirectory | ErrorKind::AlreadyExists) { Placing::NameInUse } else { Placing::CannotHoldAFile };
    }
    if free_again(&destination) != Placing::Placed {
        return Placing::NameInUse;
    }
    if fs::write(&destination, data).is_err() {
        let _ = fs::remove_file(&destination);
        return Placing::CannotHoldAFile;
    }
    match fs::symlink_metadata(&destination) {
        Ok(written) if written.len() == data.len() as u64 => Placing::Placed,
        _ => {
            let _ = fs::remove_file(&destination);
            Placing::CannotHoldAFile
        }
    }
}

/// Tell whether a name is free in its folder, `Placed` standing for free.
fn free(destination: &Path) -> Placing {
    match fs::symlink_metadata(destination) {
        Err(error) if error.kind() == ErrorKind::NotFound => Placing::Placed,
        Err(error) if error.kind() == ErrorKind::NotADirectory => Placing::NameInUse,
        Err(_) => Placing::CannotHoldAFile,
        Ok(_) => Placing::NameInUse,
    }
}

/// Tell again whether a name is free once its folders were made.
fn free_again(destination: &Path) -> Placing {
    free(destination)
}

/// Tell whether Windows can hold a file at a name: no part it refuses, reserves for a device or
/// reads as `.git`.
pub fn windows_can_hold(rel: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(rel) else { return false };
    text.split('/').all(|part| {
        let refused = |letter: char| "<>:\"|?*\\".contains(letter) || (letter as u32) < 32;
        let stem = part.split('.').next().unwrap_or("").trim_end_matches(' ').to_lowercase();
        let lowered = part.to_lowercase();
        !part.is_empty() && part != "." && part != ".." && !part.ends_with(['.', ' ']) && !part.chars().any(refused) && !reserved(&stem) && lowered != ".git" && lowered != "git~1"
    })
}

/// Tell whether Windows reserves a name's stem for a device.
fn reserved(stem: &str) -> bool {
    const DEVICES: [&str; 6] = ["con", "prn", "aux", "nul", "conin$", "conout$"];
    let port = ["com", "lpt"].iter().any(|prefix| stem.strip_prefix(prefix).is_some_and(|rest| rest.chars().count() == 1 && rest.chars().all(|last| "123456789\u{b9}\u{b2}\u{b3}".contains(last))));
    DEVICES.contains(&stem) || port
}
