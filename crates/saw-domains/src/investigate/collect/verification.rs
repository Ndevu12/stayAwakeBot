//! Verifies an evidence folder against its manifest before anything reads it, naming the first file
//! that is missing, unsafe to read or changed.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Component, Path};

use sha2::{Digest, Sha256};

use saw_model::documents::evidence_manifest::{EvidenceManifest, MANIFEST_FILE};
use saw_platform::files::{Follow, read_regular};
use saw_utils::encodings::hex::lower_hex;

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

/// An evidence folder that verified: its manifest, and the manifest's own sha256 a recipient compares
/// with the one the collector shared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEvidence {
    pub manifest: EvidenceManifest,
    pub manifest_sha256: String,
}

/// Gives an evidence folder's manifest once the folder holds no link and no file the manifest does not
/// list, its accounts match its folders, and every listed file has the size and sha256 it records.
pub fn verify_evidence(folder: &Path) -> Result<VerifiedEvidence, EvidenceRefusal> {
    let refused = |file: &str, reason: String| EvidenceRefusal { file: file.into(), reason };
    let read = read_regular(&folder.join(MANIFEST_FILE), LARGEST_MANIFEST, Follow::NoLinks, None).map_err(|error| refused(MANIFEST_FILE, format!("could not be read: {error}")))?;
    let manifest = EvidenceManifest::from_json(&read).map_err(|error| refused(MANIFEST_FILE, format!("is not a manifest saw wrote: {error}")))?;
    if let Some(outside) = manifest.files.iter().find(|listed| !stays_inside(&listed.path)) {
        return Err(refused(&outside.path, "names a place outside the evidence folder".into()));
    }
    let listed = Listed::of(&manifest);
    if let Some((entry, reason)) = first_unexpected(folder, "", &listed) {
        return Err(refused(&entry, reason.into()));
    }
    if let Some((entry, reason)) = account_mismatch(folder, &manifest.accounts) {
        return Err(refused(&entry, reason.into()));
    }
    if let Some(account) = manifest.accounts.iter().find(|account| !in_grammar(account, "-")) {
        return Err(refused(account, "is not an account name GitHub allows: it may hold only letters, digits and `-`".into()));
    }
    if let Some(listed) = manifest.files.iter().find(|listed| !listed.path.split('/').all(|part| in_grammar(part, "._-"))) {
        return Err(refused(&listed.path, "is not a name GitHub allows: it may hold only letters, digits, `.`, `_` and `-`".into()));
    }
    for listed in &manifest.files {
        let (sha256, bytes) = file_digest(&folder.join(&listed.path)).map_err(|reason| refused(&listed.path, reason))?;
        if bytes != listed.bytes {
            return Err(refused(&listed.path, format!("holds {bytes} bytes, not the {} the manifest records", listed.bytes)));
        }
        if sha256 != listed.sha256 {
            return Err(refused(&listed.path, "does not have the sha256 the manifest records: it changed after collection".into()));
        }
    }
    Ok(VerifiedEvidence { manifest, manifest_sha256: lower_hex(&Sha256::digest(&read)) })
}

/// The files a manifest lists, and the folders that may hold them: each listed file's folders and
/// each account's folder.
struct Listed<'a> {
    files: BTreeSet<&'a str>,
    folders: BTreeSet<String>,
}

impl<'a> Listed<'a> {
    /// Gather what a manifest lists.
    fn of(manifest: &'a EvidenceManifest) -> Listed<'a> {
        let files: BTreeSet<&str> = manifest.files.iter().map(|file| file.path.as_str()).chain([MANIFEST_FILE]).collect();
        let mut folders: BTreeSet<String> = manifest.accounts.iter().map(|account| account.to_ascii_lowercase()).collect();
        for file in &files {
            folders.extend(file.match_indices('/').map(|(at, _)| file[..at].to_string()));
        }
        Listed { files, folders }
    }

    /// Tell whether a folder may hold listed files: a listed file's folder, or an account's in any case.
    fn holds_folder(&self, path: &str) -> bool {
        self.folders.contains(path) || (!path.contains('/') && self.folders.contains(&path.to_ascii_lowercase()))
    }
}

/// Name the first link, file of another kind, or file or folder the manifest does not list under a
/// folder, with what is wrong with it, never following a link.
fn first_unexpected(folder: &Path, inside: &str, listed: &Listed<'_>) -> Option<(String, &'static str)> {
    let shown = |name: &str| if inside.is_empty() { name.to_string() } else { format!("{inside}/{name}") };
    let mut entries: Vec<fs::DirEntry> = match fs::read_dir(folder).and_then(Iterator::collect) {
        Ok(entries) => entries,
        Err(_) => return Some((shown("."), "could not be listed")),
    };
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let path = shown(&entry.file_name().to_string_lossy());
        let Ok(kind) = entry.file_type() else { return Some((path, "could not be read")) };
        let found = if kind.is_symlink() {
            Some((path, "is a link: an evidence folder holds none"))
        } else if kind.is_dir() && !listed.holds_folder(&path) {
            Some((path, "is a folder the manifest lists no file in: it was added after collection"))
        } else if kind.is_dir() {
            first_unexpected(&entry.path(), &path, listed)
        } else if !kind.is_file() {
            Some((path, "is not a regular file"))
        } else {
            (!listed.files.contains(path.as_str())).then_some((path, "is not one the manifest lists: it was added after collection"))
        };
        if found.is_some() {
            return found;
        }
    }
    None
}

/// Name an account the manifest lists with no folder, or a folder it does not list, letter case aside.
fn account_mismatch(folder: &Path, accounts: &[String]) -> Option<(String, &'static str)> {
    let Ok(entries) = fs::read_dir(folder).and_then(Iterator::collect::<Result<Vec<fs::DirEntry>, _>>) else { return Some((".".into(), "could not be listed")) };
    let mut folders = Vec::new();
    for entry in entries {
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => folders.push(entry.file_name().to_string_lossy().into_owned()),
            Ok(_) => {}
            Err(_) => return Some((entry.file_name().to_string_lossy().into_owned(), "could not be read")),
        }
    }
    let missing = accounts.iter().find(|account| !folders.iter().any(|name| name.eq_ignore_ascii_case(account)));
    if let Some(account) = missing {
        return Some((account.clone(), "is an account the manifest names with no folder"));
    }
    let unnamed = folders.into_iter().find(|name| !accounts.iter().any(|account| account.eq_ignore_ascii_case(name)));
    unnamed.map(|name| (name, "is a folder of an account the manifest does not name"))
}

/// Tell whether a name holds only ASCII letters, digits and the given marks.
fn in_grammar(name: &str, marks: &str) -> bool {
    !name.is_empty() && name.chars().all(|ch| ch.is_ascii_alphanumeric() || marks.contains(ch))
}

/// Tells whether a manifest path names a place inside the folder: plain names joined by `/`.
fn stays_inside(path: &str) -> bool {
    !path.is_empty() && !path.contains('\\') && Path::new(path).components().all(|part| matches!(part, Component::Normal(_)))
}
