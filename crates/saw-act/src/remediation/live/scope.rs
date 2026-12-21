//! Names the folders a scan leaves out and the bytes a confirmed path reads as.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::Path;

use saw_model::finding::Finding;
use sha2::{Digest, Sha256};

use crate::remediation::installed::kept_paths;

/// Tell whether the scan leaves a path unread: some folder on its way is left out by name, unless a kept folder holds it.
pub fn unread(path: &str, exclude_dirs: &BTreeSet<String>, kept: &[String]) -> bool {
    if kept.iter().any(|folder| path == folder || path.starts_with(&format!("{folder}/"))) {
        return false;
    }
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty() && *part != ".").collect();
    parts.split_last().is_some_and(|(_, folders)| folders.iter().any(|part| exclude_dirs.contains(*part)))
}

/// Name each outermost folder on disk the scan leaves out by name, other than git's store, the folders read whole and the names left out.
pub fn skipped_within(repo: &Path, exclude_dirs: &BTreeSet<String>, read_whole: &[String], leave_out: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    walk(repo, "", exclude_dirs, read_whole, leave_out, &mut found);
    found.sort();
    found
}

/// Look through one folder for the folders a scan leaves out, going down only into real folders.
fn walk(folder: &Path, relative: &str, names: &BTreeSet<String>, read_whole: &[String], leave_out: &[&str], found: &mut Vec<String>) {
    let Ok(listing) = fs::read_dir(folder) else { return };
    for entry in listing.flatten() {
        let place = entry.path();
        if !place.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let here = if relative.is_empty() { name.clone() } else { format!("{relative}/{name}") };
        let link = place.is_symlink();
        if name == ".git" || read_whole.contains(&here) {
            continue;
        }
        if names.contains(&name) {
            if !leave_out.contains(&name.as_str()) && !link {
                found.push(here);
            }
        } else if !link {
            walk(&place, &here, names, read_whole, leave_out, found);
        }
    }
}

/// The SHA-256 digests of the bytes each confirmed path reads as, through a link too, for files within the limit.
pub fn digests(repo: &Path, findings: &[Finding], limit: u64) -> HashSet<Vec<u8>> {
    let paths: BTreeSet<String> = findings.iter().map(|finding| finding.path.with_surrogates_replaced()).collect();
    paths
        .iter()
        .filter_map(|path| {
            let target = repo.join(path);
            fs::metadata(&target).ok().filter(|meta| meta.is_file() && meta.len() <= limit)?;
            fs::read(&target).ok().map(|bytes| Sha256::digest(&bytes).to_vec())
        })
        .collect()
}

/// The kept folders that are there, as real folders written relative to the repository, sorted.
pub fn kept_within(repo: &Path, keep: &[String]) -> Vec<String> {
    let found: BTreeSet<String> = kept_paths(repo, keep)
        .into_iter()
        .filter(|path| path.is_dir() && !path.is_symlink())
        .filter_map(|path| path.strip_prefix(repo).ok().map(|relative| relative.to_string_lossy().into_owned()))
        .collect();
    found.into_iter().collect()
}
