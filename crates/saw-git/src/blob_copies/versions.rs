//! Asks git which versions of a path the repository stores.

use std::collections::{BTreeMap, BTreeSet};

use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::repository_queries::RepositoryQueries;

const PATHS_PER_CALL: usize = 256;

/// List every version any commit stored at the given paths. Takes the queries and the paths as main
/// holds them. Returns `(path, object id)` pairs, or None when git could not say.
pub fn committed_versions(queries: &RepositoryQueries<'_>, originals: &[SurrogateText]) -> Option<BTreeSet<(SurrogateText, String)>> {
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
            let path = decoded(fields.next().unwrap_or_default());
            for id in &parts[2..4] {
                if id.iter().any(|byte| *byte != b'0') {
                    versions.insert((path.clone(), String::from_utf8_lossy(id).into_owned()));
                }
            }
        }
    }
    Some(versions)
}

/// Read what the current commit stores at the given paths. Takes the queries and the paths as main
/// holds them. Returns each stored path's object id, or None when git could not say.
pub fn versions_at_head(queries: &RepositoryQueries<'_>, originals: &[SurrogateText]) -> Option<BTreeMap<SurrogateText, String>> {
    let mut at_head = BTreeMap::new();
    for chunk in originals.chunks(PATHS_PER_CALL) {
        let listed = queries.output(&["ls-tree", "-r", "-z", "--full-tree", "HEAD", "--"], as_paths(chunk), Vec::new())?;
        for entry in listed.split(|byte| *byte == 0).filter(|entry| !entry.is_empty()) {
            let tab = entry.iter().position(|byte| *byte == b'\t').unwrap_or(entry.len());
            let parts: Vec<&[u8]> = entry[..tab].split(u8::is_ascii_whitespace).filter(|part| !part.is_empty()).collect();
            if parts.len() == 3 {
                let path = decoded(entry.get(tab + 1..).unwrap_or_default());
                at_head.insert(path, String::from_utf8_lossy(parts[2]).into_owned());
            }
        }
    }
    Some(at_head)
}

/// Encode paths to the bytes git stores for them. Takes the paths main holds. Returns their
/// bytes, leaving out a path no bytes write.
fn as_paths(paths: &[SurrogateText]) -> Vec<Vec<u8>> {
    paths.iter().filter_map(encoded).collect()
}
