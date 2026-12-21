//! The text files of the checked-out commit that mention a file by name.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::history::GitRepo;
use saw_git::history::deliveries::{entries_at, read_blobs};
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::tree_paths::name_of;

/// The most paths whose mentions are looked up.
pub const MENTIONS_COUNTED: usize = 60;
const MENTIONS_READ_EACH: u64 = 8 * 1024 * 1024;
const MENTIONS_READ_TOTAL: u64 = 128 * 1024 * 1024;
const BINARY_PROBE: usize = 8000;

/// Map each of the first sixty paths to the text files at HEAD naming its file name, None when a file could not be read.
pub fn files_naming(
    repo: &GitRepo<'_>,
    paths: &[SurrogateText],
) -> Option<BTreeMap<SurrogateText, BTreeSet<SurrogateText>>> {
    let held = entries_at(repo, "HEAD", None)?;
    let files: Vec<(SurrogateText, String)> = held
        .into_iter()
        .filter(|(_, entry)| entry.is_blob())
        .map(|(path, entry)| (path, entry.oid))
        .collect();
    let oids: Vec<String> = files.iter().map(|(_, oid)| oid.clone()).collect();
    let bodies = read_blobs(repo, &oids, MENTIONS_READ_EACH, MENTIONS_READ_TOTAL);
    if oids.iter().any(|oid| !bodies.contains_key(oid)) {
        return None;
    }
    let texts: Vec<(&SurrogateText, &Vec<u8>)> = files
        .iter()
        .map(|(path, oid)| (path, &bodies[oid]))
        .filter(|(_, body)| !body[..body.len().min(BINARY_PROBE)].contains(&0))
        .collect();
    let mut asked: Vec<&SurrogateText> = Vec::new();
    for path in paths {
        if !asked.contains(&path) {
            asked.push(path);
        }
    }
    let mut out = BTreeMap::new();
    for path in asked.into_iter().take(MENTIONS_COUNTED) {
        let name = encoded(&name_of(path)).unwrap_or_default();
        let naming = texts
            .iter()
            .filter(|(_, body)| !name.is_empty() && contains(body, &name))
            .map(|(other, _)| (*other).clone())
            .collect();
        out.insert(path.clone(), naming);
    }
    Some(out)
}

/// Tell whether bytes hold a run of bytes.
fn contains(body: &[u8], wanted: &[u8]) -> bool {
    body.windows(wanted.len()).any(|window| window == wanted)
}
