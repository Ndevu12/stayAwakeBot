//! Counts the object copies a repository's object stores hold, its alternates' included.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MOST_ALTERNATE_DEPTH: usize = 5;
const MOST_ALTERNATES_BYTES: u64 = 1 << 20;
const INDEX_V2_MAGIC: [u8; 4] = [0xff, b't', b'O', b'c'];

/// Count every object copy the stores reached from an object folder hold: each loose file and each
/// pack index entry. None when a store cannot be read or holds a pack with no index.
pub fn stored_copies(objects: &Path) -> Option<u64> {
    let mut seen = BTreeSet::new();
    let mut pending = vec![(objects.to_path_buf(), 0)];
    let mut total = 0u64;
    while let Some((store, depth)) = pending.pop() {
        let Ok(real) = fs::canonicalize(&store) else { continue };
        if !seen.insert(real) {
            continue;
        }
        total = total.checked_add(loose_copies(&store)?)?.checked_add(packed_copies(&store.join("pack"))?)?;
        for alternate in alternates(&store) {
            if depth >= MOST_ALTERNATE_DEPTH {
                return None;
            }
            pending.push((alternate, depth + 1));
        }
    }
    Some(total)
}

/// Read the stores an object folder names as its alternates, each relative one taken from that folder.
fn alternates(store: &Path) -> Vec<PathBuf> {
    let listed = store.join("info").join("alternates");
    let Ok(meta) = fs::metadata(&listed) else { return Vec::new() };
    if !meta.is_file() || meta.len() > MOST_ALTERNATES_BYTES {
        return Vec::new();
    }
    let text = fs::read_to_string(&listed).unwrap_or_default();
    text.lines().filter(|line| !line.is_empty() && !line.starts_with('#')).map(|line| store.join(line.trim_matches('"'))).collect()
}

/// Count the loose object files in a store's two-letter folders. None when one of them cannot be listed.
fn loose_copies(store: &Path) -> Option<u64> {
    let mut total = 0u64;
    for first in 0..=255u8 {
        let entries = match fs::read_dir(store.join(format!("{first:02x}"))) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        for entry in entries {
            let name = entry.ok()?.file_name();
            let name = name.to_string_lossy();
            if matches!(name.len(), 38 | 62) && name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                total += 1;
            }
        }
    }
    Some(total)
}

/// Count the entries of every pack index in a store's pack folder. None for a pack with no index or a folder that cannot be listed.
fn packed_copies(folder: &Path) -> Option<u64> {
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(0),
        Err(_) => return None,
    };
    let mut total = 0u64;
    for entry in entries {
        let path = entry.ok()?.path();
        match path.extension().and_then(|extension| extension.to_str()) {
            Some("pack") if !path.with_extension("idx").is_file() => return None,
            Some("idx") if path.with_extension("pack").is_file() => total = total.checked_add(index_entries(&path)?)?,
            _ => {}
        }
    }
    Some(total)
}

/// Read how many objects a pack index names, from the last count of its fan-out table.
fn index_entries(path: &Path) -> Option<u64> {
    let mut file = File::open(path).ok()?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).ok()?;
    let last_count_at = if magic == INDEX_V2_MAGIC { 8 + 255 * 4 } else { 255 * 4 };
    file.seek(SeekFrom::Start(last_count_at)).ok()?;
    let mut count = [0u8; 4];
    file.read_exact(&mut count).ok()?;
    Some(u64::from(u32::from_be_bytes(count)))
}
