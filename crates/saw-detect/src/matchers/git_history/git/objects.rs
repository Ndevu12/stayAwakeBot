//! Reads stored blobs in batches: one git process asks every size, one reads every body.

use std::collections::{HashMap, HashSet};

use saw_utils::characters::is_space;

use crate::matchers::git_history::git::GitRepo;

/// Frame each object of a `cat-file --batch` stream. Takes the raw stream. Returns each object's
/// id, kind, body and whether the body was whole; an id git did not resolve has empty ones.
pub fn batch_objects(raw: &[u8]) -> Vec<(String, String, Vec<u8>, bool)> {
    let mut objects = Vec::new();
    let mut at = 0;
    while at < raw.len() {
        let Some(newline) = raw[at..].iter().position(|byte| *byte == b'\n').map(|offset| at + offset) else { break };
        let parts: Vec<&[u8]> = raw[at..newline].split(|byte| byte.is_ascii_whitespace() || *byte == 0x0b).filter(|part| !part.is_empty()).collect();
        if parts.len() < 3 || parts[2].is_empty() || !parts[2].iter().all(u8::is_ascii_digit) {
            objects.push((String::new(), String::new(), Vec::new(), false));
            at = newline + 1;
            continue;
        }
        let size: usize = String::from_utf8_lossy(parts[2]).parse().unwrap_or(usize::MAX);
        let start = (newline + 1).min(raw.len());
        let end = start.saturating_add(size).min(raw.len());
        let body = raw[start..end].to_vec();
        let whole = body.len() == size;
        objects.push((String::from_utf8_lossy(parts[0]).into_owned(), String::from_utf8_lossy(parts[1]).into_owned(), body, whole));
        at = start.saturating_add(size).saturating_add(1);
    }
    objects
}

/// Ask the size of several stored blobs in one pass, reading none. Takes the repository and the
/// ids. Returns each blob's size in the order git answered, or None when git could not answer.
pub fn blob_sizes(repo: &GitRepo<'_>, oids: &[String]) -> Option<Vec<(String, u64)>> {
    let mut seen = HashSet::new();
    let wanted: Vec<&str> = oids.iter().map(String::as_str).filter(|oid| seen.insert(*oid)).collect();
    if wanted.is_empty() {
        return Some(Vec::new());
    }
    let sized = repo.bytes_fed(&["cat-file", "--batch-check"], wanted.join("\n").into_bytes())?;
    let mut sizes: Vec<(String, u64)> = Vec::new();
    let mut position: HashMap<String, usize> = HashMap::new();
    for line in crate::lines::split_lines(&String::from_utf8_lossy(&sized)) {
        let parts: Vec<&str> = line.split(is_space).filter(|part| !part.is_empty()).collect();
        if parts.len() == 3 && parts[1] == "blob" && !parts[2].is_empty() && parts[2].bytes().all(|byte| byte.is_ascii_digit()) {
            let size = parts[2].parse().unwrap_or(u64::MAX);
            match position.get(parts[0]) {
                Some(at) => sizes[*at].1 = size,
                None => {
                    position.insert(parts[0].to_string(), sizes.len());
                    sizes.push((parts[0].to_string(), size));
                }
            }
        }
    }
    Some(sizes)
}

/// Read stored blobs in one pass, smallest first. Takes the repository, the ids, the largest blob
/// to read and the most bytes in all. Returns each blob read whole; one too large, missing or past
/// the total is left out.
pub fn read_blobs(repo: &GitRepo<'_>, oids: &[String], largest: u64, total: u64) -> std::collections::BTreeMap<String, Vec<u8>> {
    let Some(mut sizes) = blob_sizes(repo, oids) else { return Default::default() };
    sizes.sort_by_key(|(_, size)| *size);
    let mut chosen: Vec<&str> = Vec::new();
    let mut taken: u64 = 0;
    for (oid, size) in &sizes {
        if *size <= largest && taken.saturating_add(*size) <= total {
            chosen.push(oid);
            taken += size;
        }
    }
    if chosen.is_empty() {
        return Default::default();
    }
    let Some(raw) = repo.bytes_fed(&["cat-file", "--batch"], chosen.join("\n").into_bytes()) else { return Default::default() };
    batch_objects(&raw).into_iter().filter(|(_, kind, _, whole)| *whole && kind == "blob").map(|(oid, _, body, _)| (oid, body)).collect()
}
