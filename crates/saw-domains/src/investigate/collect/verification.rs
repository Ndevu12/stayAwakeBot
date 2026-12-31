//! Verifies an evidence folder against its manifest before anything reads it, naming the first file
//! that is missing, unsafe to read or changed.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Component, Path};

use saw_model::documents::evidence_manifest::{EvidenceManifest, MANIFEST_FILE};
use saw_platform::files::{Follow, read_regular};

use super::evidence_files::file_digest;

/// The most bytes a manifest may hold.
const LARGEST_MANIFEST: u64 = 64 << 20;

/// Why an evidence folder was refused: the file that failed and what was wrong with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRefusal {
    pub file: String,
    pub reason: String,
}

impl fmt::Display for EvidenceRefusal {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "the evidence file {} {}", self.file, self.reason)
    }
}

/// Gives an evidence folder's manifest once every file it lists has the size and sha256 it records.
pub fn verify_evidence(folder: &Path) -> Result<EvidenceManifest, EvidenceRefusal> {
    let refused = |file: &str, reason: String| EvidenceRefusal { file: file.into(), reason };
    let read = read_regular(&folder.join(MANIFEST_FILE), LARGEST_MANIFEST, Follow::NoLinks, None).map_err(|error| refused(MANIFEST_FILE, format!("could not be read: {error}")))?;
    let manifest = EvidenceManifest::from_json(&read).map_err(|error| refused(MANIFEST_FILE, format!("is not a manifest saw wrote: {error}")))?;
    for listed in &manifest.files {
        if !stays_inside(&listed.path) {
            return Err(refused(&listed.path, "names a place outside the evidence folder".into()));
        }
        let (sha256, bytes) = file_digest(&folder.join(&listed.path)).map_err(|reason| refused(&listed.path, reason))?;
        if bytes != listed.bytes {
            return Err(refused(&listed.path, format!("holds {bytes} bytes, not the {} the manifest records", listed.bytes)));
        }
        if sha256 != listed.sha256 {
            return Err(refused(&listed.path, "does not have the sha256 the manifest records: it changed after collection".into()));
        }
    }
    let listed: BTreeSet<&str> = manifest.files.iter().map(|file| file.path.as_str()).chain([MANIFEST_FILE]).collect();
    if let Some(added) = first_unlisted(folder, "", &listed) {
        return Err(refused(&added, "is not one the manifest lists: it was added after collection".into()));
    }
    Ok(manifest)
}

/// Name the first file or link under a folder the manifest does not list, a folder named by its path.
fn first_unlisted(folder: &Path, inside: &str, listed: &BTreeSet<&str>) -> Option<String> {
    let mut entries: Vec<fs::DirEntry> = match fs::read_dir(folder) {
        Ok(entries) => entries.filter_map(Result::ok).collect(),
        Err(_) => return Some(if inside.is_empty() { ".".into() } else { inside.into() }),
    };
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = if inside.is_empty() { name } else { format!("{inside}/{name}") };
        let is_folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
        let found = if is_folder { first_unlisted(&entry.path(), &path, listed) } else { (!listed.contains(path.as_str())).then_some(path) };
        if found.is_some() {
            return found;
        }
    }
    None
}

/// Tells whether a manifest path names a place inside the folder: plain names joined by `/`.
fn stays_inside(path: &str) -> bool {
    !path.is_empty() && !path.contains('\\') && Path::new(path).components().all(|part| matches!(part, Component::Normal(_)))
}
