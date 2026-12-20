//! The census of the objects a repository's object stores hold, its alternates' included.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const MOST_ALTERNATE_DEPTH: usize = 5;
const MOST_ALTERNATES_BYTES: u64 = 1 << 20;
const INDEX_V2_MAGIC: [u8; 4] = [0xff, b't', b'O', b'c'];

/// Where one copy of an object is stored: a loose file, or a pack named by its pack file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum StoredCopy {
    Loose(PathBuf),
    Packed(PathBuf),
}

/// The objects the stores hold: how many distinct ids, where each id stored more than once keeps every copy, and whether the stores hold more than loose objects and plain packs.
#[derive(Debug, Default)]
pub struct Census {
    pub distinct: u64,
    pub duplicated: BTreeMap<String, Vec<StoredCopy>>,
    pub beyond_loose_and_packs: bool,
}

const PLAIN_PACK_FILES: [&str; 5] = ["pack", "idx", "rev", "bitmap", "mtimes"];

/// Take the census of the stores reached from an object folder, for ids of a given length in bytes. None when a store cannot be read or holds a pack with no index.
pub fn census(objects: &Path, id_bytes: usize) -> Option<Census> {
    let mut places = Vec::new();
    let mut ids: Vec<(Box<[u8]>, usize)> = Vec::new();
    let mut beyond = false;
    for store in stores(objects)? {
        beyond |= fs::symlink_metadata(store.join("info").join("alternates")).is_ok() || !only_object_folders(&store)?;
        places.push(Place::LooseIn(store.clone()));
        loose_ids(&store, id_bytes, places.len() - 1, &mut ids, &mut beyond)?;
        for pack in indexed_packs(&store.join("pack"), &mut beyond)? {
            places.push(Place::Pack(pack.clone()));
            let at = places.len() - 1;
            ids.extend(index_ids(&pack.with_extension("idx"), id_bytes)?.into_iter().map(|id| (id, at)));
        }
    }
    ids.sort_unstable();
    let mut taken = Census { beyond_loose_and_packs: beyond, ..Census::default() };
    for run in ids.chunk_by(|one, other| one.0 == other.0) {
        taken.distinct += 1;
        if run.len() > 1 {
            let oid = hex(&run[0].0);
            let copies = run.iter().map(|(_, at)| match &places[*at] {
                Place::LooseIn(store) => StoredCopy::Loose(store.join(&oid[..2]).join(&oid[2..])),
                Place::Pack(pack) => StoredCopy::Packed(pack.clone()),
            });
            taken.duplicated.insert(oid.clone(), copies.collect());
        }
    }
    Some(taken)
}

/// A store's loose folders, or one of its packs.
enum Place {
    LooseIn(PathBuf),
    Pack(PathBuf),
}

/// Give every store reached from an object folder, its alternates' included, each once. None when alternates nest too deep.
fn stores(objects: &Path) -> Option<Vec<PathBuf>> {
    let mut seen = BTreeSet::new();
    let mut pending = vec![(objects.to_path_buf(), 0)];
    let mut found = Vec::new();
    while let Some((store, depth)) = pending.pop() {
        let Ok(real) = fs::canonicalize(&store) else { continue };
        if !seen.insert(real) {
            continue;
        }
        for alternate in alternates(&store) {
            if depth >= MOST_ALTERNATE_DEPTH {
                return None;
            }
            pending.push((alternate, depth + 1));
        }
        found.push(store);
    }
    Some(found)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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

/// Tell whether a store holds only its two-letter folders, its pack folder and its info folder. None when it cannot be listed.
fn only_object_folders(store: &Path) -> Option<bool> {
    for entry in fs::read_dir(store).ok()? {
        let name = entry.ok()?.file_name();
        let name = name.to_string_lossy();
        let loose_folder = name.len() == 2 && name.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase());
        if !loose_folder && name != "pack" && name != "info" {
            return Some(false);
        }
    }
    Some(true)
}

/// Add the id of every loose object file in a store's two-letter folders, marking any other file found there. None when one of them cannot be listed.
fn loose_ids(store: &Path, id_bytes: usize, at: usize, ids: &mut Vec<(Box<[u8]>, usize)>, beyond: &mut bool) -> Option<()> {
    for first in 0..=255u8 {
        let entries = match fs::read_dir(store.join(format!("{first:02x}"))) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        for entry in entries {
            let name = entry.ok()?.file_name();
            let name = name.to_string_lossy();
            if name.len() + 2 != id_bytes * 2 || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                *beyond = true;
                continue;
            }
            let id = std::iter::once(first).chain((0..name.len()).step_by(2).filter_map(|from| u8::from_str_radix(&name[from..from + 2], 16).ok()));
            ids.push((id.collect(), at));
        }
    }
    Some(())
}

/// List the packs in a store's pack folder that have an index, marking any file there but a plain pack's. None for a pack with no index or a folder that cannot be listed.
fn indexed_packs(folder: &Path, beyond: &mut bool) -> Option<Vec<PathBuf>> {
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    let mut packs = Vec::new();
    for entry in entries {
        let path = entry.ok()?.path();
        let extension = path.extension().and_then(|extension| extension.to_str());
        *beyond |= !extension.is_some_and(|extension| PLAIN_PACK_FILES.contains(&extension)) || path.file_name().is_some_and(|name| name.to_string_lossy().starts_with("multi-pack-index"));
        if extension == Some("pack") {
            path.with_extension("idx").is_file().then_some(())?;
            packs.push(path);
        }
    }
    Some(packs)
}

/// Read the ids a pack index names. None for an index too short for the count it gives.
fn index_ids(path: &Path, id_bytes: usize) -> Option<Vec<Box<[u8]>>> {
    let bytes = fs::read(path).ok()?;
    let (version_two, table) = match bytes.get(..4) {
        Some(magic) if magic == INDEX_V2_MAGIC => (true, 8),
        _ => (false, 0),
    };
    let count = u32::from_be_bytes(bytes.get(table + 255 * 4..table + 256 * 4)?.try_into().ok()?) as usize;
    let (first, stride, skip) = match version_two {
        true => (table + 256 * 4, id_bytes, 0),
        false => (256 * 4, 4 + id_bytes, 4),
    };
    (0..count).map(|at| bytes.get(first + at * stride + skip..first + at * stride + skip + id_bytes).map(Box::from)).collect()
}
