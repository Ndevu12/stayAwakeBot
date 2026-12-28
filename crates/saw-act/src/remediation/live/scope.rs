//! Names the folders a scan leaves out and the bytes a confirmed path reads as.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::Path;

use saw_model::finding::Finding;
use saw_platform::files::{path_of_text, with_every_folder_there};
use saw_platform::os_text::os_text;
use saw_utils::encodings::surrogate_text::SurrogateText;
use sha2::{Digest, Sha256};

use crate::remediation::installed::kept_paths;

const SLASH: u32 = '/' as u32;

/// Tell whether a name is one of the given names.
fn named(name: &[u32], names: &BTreeSet<String>) -> bool {
    SurrogateText::from_code_points(name.to_vec()).as_str().is_some_and(|text| names.contains(text))
}

/// Tell whether the scan leaves a path unread: some folder on its way is left out by name, unless a kept folder holds it.
pub fn unread(path: &SurrogateText, exclude_dirs: &BTreeSet<String>, kept: &[SurrogateText]) -> bool {
    let points = path.code_points();
    let inside = |folder: &SurrogateText| {
        let folder = folder.code_points();
        points == folder || (points.starts_with(&folder) && points.get(folder.len()) == Some(&SLASH))
    };
    if kept.iter().any(inside) {
        return false;
    }
    let parts: Vec<&[u32]> = points.split(|point| *point == SLASH).filter(|part| !part.is_empty() && *part != ['.' as u32]).collect();
    parts.split_last().is_some_and(|(_, folders)| folders.iter().any(|part| named(part, exclude_dirs)))
}

/// Name each outermost folder on disk the scan leaves out by name, other than git's store, the folders read whole and the names left out.
pub fn skipped_within(repo: &Path, exclude_dirs: &BTreeSet<String>, read_whole: &[SurrogateText], leave_out: &[&str]) -> Vec<SurrogateText> {
    let mut found = Vec::new();
    walk(repo, Path::new(""), exclude_dirs, read_whole, leave_out, &mut found);
    found.sort();
    found
}

/// Look through one folder for the folders a scan leaves out, going down only into real folders.
fn walk(folder: &Path, relative: &Path, names: &BTreeSet<String>, read_whole: &[SurrogateText], leave_out: &[&str], found: &mut Vec<SurrogateText>) {
    let Ok(listing) = fs::read_dir(folder) else { return };
    for entry in listing.flatten() {
        let place = entry.path();
        if !place.is_dir() {
            continue;
        }
        let name = os_text(&entry.file_name());
        let below = relative.join(entry.file_name());
        let here = os_text(below.as_os_str());
        let link = place.is_symlink();
        if name.as_str() == Some(".git") || read_whole.contains(&here) {
            continue;
        }
        if named(&name.code_points(), names) {
            if !name.as_str().is_some_and(|text| leave_out.contains(&text)) && !link {
                found.push(here);
            }
        } else if !link {
            walk(&place, &below, names, read_whole, leave_out, found);
        }
    }
}

/// The SHA-256 digests of the bytes each confirmed path reads as, through a link too, for files within the limit.
pub fn digests(repo: &Path, findings: &[Finding], limit: u64) -> HashSet<Vec<u8>> {
    let paths: BTreeSet<&SurrogateText> = findings.iter().map(|finding| &finding.path).collect();
    paths
        .iter()
        .filter_map(|path| {
            let target = repo.join(path_of_text(path)?);
            let target = with_every_folder_there(&target);
            fs::metadata(&target).ok().filter(|meta| meta.is_file() && meta.len() <= limit)?;
            fs::read(&target).ok().map(|bytes| Sha256::digest(&bytes).to_vec())
        })
        .collect()
}

/// The kept folders that are there, as real folders written relative to the repository, sorted.
pub fn kept_within(repo: &Path, keep: &[SurrogateText]) -> Vec<SurrogateText> {
    let found: BTreeSet<SurrogateText> = kept_paths(repo, keep)
        .into_iter()
        .filter(|path| path.is_dir() && !path.is_symlink())
        .filter_map(|path| path.strip_prefix(repo).ok().map(|relative| os_text(relative.as_os_str())))
        .collect();
    found.into_iter().collect()
}
