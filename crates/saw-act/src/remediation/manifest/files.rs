//! Finds the manifests under a checkout and rewrites them without the named dependencies.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use saw_detect::tool_names::is_named;
use saw_detect::dependencies::installed::layout::in_kept_copies;
use saw_platform::files::{is_safe_write_target, path_of_text, path_text};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{MANIFEST, MAX_MANIFEST_BYTES, drop_from_manifest};

/// The folders the manifest walk never enters.
const NOT_WALKED: [&str; 3] = [".git", "node_modules", ".venv"];

/// List every manifest under a checkout saw may rewrite, without following a link.
pub fn manifests(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if in_kept_copies(root) {
        return found;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(here) = stack.pop() {
        let Ok(entries) = fs::read_dir(&here) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = fs::symlink_metadata(&path).map(|found| found.file_type()) else {
                continue;
            };
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                if !NOT_WALKED.iter().any(|name| entry.file_name() == *name)
                    && !in_kept_copies(&path)
                {
                    stack.push(path);
                }
            } else if entry.file_name().to_str().is_some_and(|name| is_named(name, MANIFEST)) {
                found.push(path);
            }
        }
    }
    found
}

/// Give a manifest's text without the names, computed without writing, None when it cannot be rewritten exactly.
pub fn proposed_text(root: &Path, relative: &SurrogateText, names: &BTreeSet<SurrogateText>) -> Option<String> {
    let path = root.join(path_of_text(relative)?);
    if names.is_empty() || !is_safe_write_target(&path, root) {
        return None;
    }
    drop_from_manifest(&rewritable_text(&path)?, names)
}

/// Remove the names from the manifests under a checkout, limited per manifest by `within`, giving those rewritten.
pub fn drop_dependencies(
    root: &Path,
    names: &BTreeSet<SurrogateText>,
    within: Option<&BTreeMap<SurrogateText, BTreeSet<SurrogateText>>>,
) -> Vec<SurrogateText> {
    let mut rewritten = Vec::new();
    if names.is_empty() {
        return rewritten;
    }
    for path in manifests(root) {
        let relative = path_text(path.strip_prefix(root).unwrap_or(&path));
        let here: BTreeSet<SurrogateText> = match within {
            None => names.clone(),
            Some(within) => within
                .get(&relative)
                .map(|named| names.intersection(named).cloned().collect())
                .unwrap_or_default(),
        };
        if here.is_empty() || !is_safe_write_target(&path, root) {
            continue;
        }
        let Some(out) = rewritable_text(&path).and_then(|text| drop_from_manifest(&text, &here))
        else {
            continue;
        };
        if fs::write(&path, out.as_bytes()).is_ok()
            && fs::read(&path).is_ok_and(|back| back == out.as_bytes())
        {
            rewritten.push(relative);
        }
    }
    rewritten.sort();
    rewritten
}

/// Read a manifest saw may rewrite: UTF-8, within the size bound and the only name of its file.
fn rewritable_text(path: &Path) -> Option<String> {
    let found = fs::metadata(path).ok()?;
    if found.len() > MAX_MANIFEST_BYTES || hard_links(&found) > 1 {
        return None;
    }
    String::from_utf8(fs::read(path).ok()?).ok()
}

#[cfg(unix)]
fn hard_links(found: &fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::nlink(found)
}

#[cfg(not(unix))]
fn hard_links(_found: &fs::Metadata) -> u64 {
    1
}
