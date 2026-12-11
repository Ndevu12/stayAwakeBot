//! Asks git which versions of a path the repository stores, and names stored content.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use super::super::queries::Queries;

const PATHS_PER_CALL: usize = 256;

/// List every version any commit stored at the given paths. Takes the queries and the paths.
/// Returns `(path, object id)` pairs, or None when git could not say.
pub(super) fn committed_versions(queries: &Queries<'_>, originals: &[String]) -> Option<BTreeSet<(String, String)>> {
    let mut versions = BTreeSet::new();
    for chunk in originals.chunks(PATHS_PER_CALL) {
        let args = ["log", "HEAD", "--root", "-m", "--no-renames", "--format=", "--raw", "-z", "--no-abbrev", "--"];
        let listed = queries.output(&args, as_paths(chunk), Vec::new())?;
        let mut fields = listed.split(|byte| *byte == 0);
        while let Some(meta) = fields.next() {
            let start = meta.iter().position(|byte| *byte != b'\n').unwrap_or(meta.len());
            let parts: Vec<&[u8]> = meta[start..].split(u8::is_ascii_whitespace).filter(|part| !part.is_empty()).collect();
            if parts.len() != 5 || !parts[0].starts_with(b":") {
                continue;
            }
            let path = String::from_utf8_lossy(fields.next().unwrap_or_default()).into_owned();
            for id in &parts[2..4] {
                if id.iter().any(|byte| *byte != b'0') {
                    versions.insert((path.clone(), String::from_utf8_lossy(id).into_owned()));
                }
            }
        }
    }
    Some(versions)
}

/// Read what the current commit stores at the given paths. Takes the queries and the paths.
/// Returns each stored path's object id, or None when git could not say.
pub(super) fn versions_at_head(queries: &Queries<'_>, originals: &[String]) -> Option<BTreeMap<String, String>> {
    let mut at_head = BTreeMap::new();
    for chunk in originals.chunks(PATHS_PER_CALL) {
        let listed = queries.output(&["ls-tree", "-r", "-z", "--full-tree", "HEAD", "--"], as_paths(chunk), Vec::new())?;
        for entry in listed.split(|byte| *byte == 0).filter(|entry| !entry.is_empty()) {
            let tab = entry.iter().position(|byte| *byte == b'\t').unwrap_or(entry.len());
            let parts: Vec<&[u8]> = entry[..tab].split(u8::is_ascii_whitespace).filter(|part| !part.is_empty()).collect();
            if parts.len() == 3 {
                let path = String::from_utf8_lossy(entry.get(tab + 1..).unwrap_or_default()).into_owned();
                at_head.insert(path, String::from_utf8_lossy(parts[2]).into_owned());
            }
        }
    }
    Some(at_head)
}

/// Name the blob git would store for each piece of content, in the repository's own object format.
/// Takes the queries and the contents. Returns their object ids in order, or None when git could
/// not say.
pub(super) fn object_ids(queries: &Queries<'_>, contents: &[&[u8]]) -> Option<Vec<String>> {
    if contents.is_empty() {
        return Some(Vec::new());
    }
    let folder = queries.scratch().new_dir("kept copies", None).ok()?;
    let mut listed = Vec::new();
    for (index, content) in contents.iter().enumerate() {
        let file = folder.join(index.to_string());
        fs::write(&file, content).ok()?;
        listed.extend_from_slice(file.as_os_str().as_encoded_bytes());
        listed.push(b'\n');
    }
    let named = queries.output(&["hash-object", "--no-filters", "--stdin-paths"], Vec::new(), listed)?;
    let ids: Vec<String> = String::from_utf8_lossy(&named).lines().map(str::to_string).collect();
    (ids.len() == contents.len()).then_some(ids)
}

fn as_paths(paths: &[String]) -> Vec<Vec<u8>> {
    paths.iter().map(|path| path.as_bytes().to_vec()).collect()
}
