//! Reads stored blobs in batches: one git process asks every size, one reads every body, whole or one at a time.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read};

use saw_utils::characters::is_space;
use saw_utils::program_text::split_lines;

use crate::calls::{CAT_FILE_BATCH, CAT_FILE_BATCH_CHECK};
use crate::history::GitRepo;
use crate::object_batch::{batch_header, batch_objects};

/// Ask the size of several stored blobs in one pass, reading none. Takes the repository and the
/// ids. Returns each blob's size in the order git answered, or None when git could not answer.
pub fn blob_sizes(repo: &GitRepo<'_>, oids: &[String]) -> Option<Vec<(String, u64)>> {
    let mut seen = HashSet::new();
    let wanted: Vec<&str> = oids.iter().map(String::as_str).filter(|oid| seen.insert(*oid)).collect();
    if wanted.is_empty() {
        return Some(Vec::new());
    }
    let sized = repo.bytes_fed(CAT_FILE_BATCH_CHECK.call(), wanted.join("\n").into_bytes())?;
    let mut sizes: Vec<(String, u64)> = Vec::new();
    let mut position: HashMap<String, usize> = HashMap::new();
    for line in split_lines(&String::from_utf8_lossy(&sized)) {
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
    let Some(sizes) = blob_sizes(repo, oids) else { return Default::default() };
    let chosen = chosen_within(sizes, largest, total);
    if chosen.is_empty() {
        return Default::default();
    }
    let Some(raw) = repo.bytes_fed(CAT_FILE_BATCH.call(), chosen.join("\n").into_bytes()) else { return Default::default() };
    batch_objects(&raw).into_iter().filter(|(_, kind, _, whole)| *whole && kind == "blob").map(|(oid, _, body, _)| (oid, body)).collect()
}

/// Choose the blobs read within the limits, smallest first: each no larger than the largest, all together no more than the total.
fn chosen_within(mut sizes: Vec<(String, u64)>, largest: u64, total: u64) -> Vec<String> {
    sizes.sort_by_key(|(_, size)| *size);
    let mut chosen = Vec::new();
    let mut taken: u64 = 0;
    for (oid, size) in sizes {
        let with_it = taken.saturating_add(size);
        if size <= largest && with_it <= total {
            chosen.push(oid);
            taken = with_it;
        }
    }
    chosen
}

/// Hand each blob `read_blobs` would read to a visitor as one git process sends it, and give the ids handed over.
pub fn visit_blobs(repo: &GitRepo<'_>, oids: &[String], largest: u64, total: u64, visit: &mut dyn FnMut(&str, &[u8])) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let Some(sizes) = blob_sizes(repo, oids) else { return visited };
    let chosen = chosen_within(sizes, largest, total);
    if chosen.is_empty() {
        return visited;
    }
    let Some(stream) = repo.streamed(CAT_FILE_BATCH.call(), chosen.join("\n").into_bytes()) else { return visited };
    let mut reader = BufReader::new(stream);
    let (mut header, mut body) = (Vec::new(), Vec::new());
    loop {
        header.clear();
        if !matches!(reader.read_until(b'\n', &mut header), Ok(read) if read > 0) || header.pop() != Some(b'\n') {
            break;
        }
        let Some((oid, kind, size)) = batch_header(&header) else { continue };
        body.clear();
        let mut ending = [0u8; 1];
        let whole = (&mut reader).take(size as u64).read_to_end(&mut body).is_ok_and(|read| read == size) && reader.read_exact(&mut ending).is_ok();
        if !whole {
            break;
        }
        if kind == "blob" {
            visit(&oid, &body);
            visited.insert(oid);
        }
    }
    visited
}
