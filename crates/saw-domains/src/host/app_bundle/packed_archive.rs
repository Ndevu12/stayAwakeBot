//! Lists the JavaScript modules packed inside an application's archive, the `app.asar` an Electron
//! application ships its code in, with where each module's bytes lie in the archive.

use std::io::{Read, Seek, SeekFrom};

use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

use super::archive_links::ArchiveLinks;

/// The longest archive index read.
const MAX_INDEX_BYTES: u32 = 64 * 1024 * 1024;
/// How many modules and links of one archive are listed.
const MAX_MODULES: usize = 20_000;
/// How many bytes of inner paths one archive's listing holds.
const MAX_LISTED_PATH_BYTES: usize = 64 * 1024 * 1024;
const JS_SUFFIXES: [&str; 3] = [".js", ".mjs", ".cjs"];

/// One module packed in an archive: its path inside, where its bytes start and how many there are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedModule {
    pub inner: String,
    pub start: u64,
    pub size: u64,
}

/// What listing one archive found: its modules, whether it stopped at its limit, and the inner
/// paths of the JavaScript-named links it could not follow to bytes inside the archive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackedListing {
    pub modules: Vec<PackedModule>,
    pub cut_short: bool,
    pub unresolved_links: Vec<String>,
}

/// One folder of the index being listed: its entries, the next one to list, and how long the
/// inner path of the folder is.
struct OpenFolder {
    files: Value,
    next: usize,
    path_length: usize,
}

/// List the JavaScript modules an archive holds in itself, leaving out those kept beside it
/// unpacked. Gives none when its index cannot be read.
pub fn packed_modules(archive: &mut (impl Read + Seek)) -> Option<PackedListing> {
    let mut head = [0u8; 16];
    archive.seek(SeekFrom::Start(0)).ok()?;
    archive.read_exact(&mut head).ok()?;
    let word = |at: usize| u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
    let (index_size, text_size) = (word(4), word(12));
    if word(0) != 4 || text_size > MAX_INDEX_BYTES || u64::from(text_size) + 8 > u64::from(index_size) {
        return None;
    }
    let mut text = vec![0u8; text_size as usize];
    archive.read_exact(&mut text).ok()?;
    let index = loads(std::str::from_utf8(&text).ok()?).ok()?;
    listed(&index, 8 + u64::from(index_size))
}

/// List each module an index holds at any depth, in index order, its data starting where given.
/// Gives none for an index of a shape no archive has.
fn listed(index: &Value, data_start: u64) -> Option<PackedListing> {
    let mut listing = PackedListing::default();
    let mut links = ArchiveLinks::of(index);
    let (mut path, mut listed_path_bytes) = (String::new(), 0usize);
    let mut open = vec![OpenFolder { files: index.get("files")?, next: 0, path_length: 0 }];
    while let Some(folder) = open.last_mut() {
        let next = folder.files.as_map()?.get(folder.next);
        folder.next += 1;
        path.truncate(folder.path_length);
        let Some((name, entry)) = next else {
            open.pop();
            continue;
        };
        let name = name.as_text_replacing_surrogates()?;
        path.push_str(&name);
        if let Some(files) = entry.get("files") {
            files.as_map()?;
            path.push('/');
            open.push(OpenFolder { files, next: 0, path_length: path.len() });
            continue;
        }
        if matches!(entry.get("unpacked"), Some(Value::Bool(true))) || !is_javascript(&name) {
            continue;
        }
        listed_path_bytes += path.len();
        if listing.modules.len() + listing.unresolved_links.len() >= MAX_MODULES || listed_path_bytes > MAX_LISTED_PATH_BYTES {
            listing.cut_short = true;
            return Some(listing);
        }
        let Some(link) = entry.get("link") else {
            listing.modules.push(packed_module(&path, &entry, data_start)?);
            continue;
        };
        match links.target(&link) {
            Some((_, target)) if target.get("files").is_some() => {}
            Some((target_name, target)) if matches!(target.get("unpacked"), Some(Value::Bool(true))) && is_javascript(&target_name) => {}
            Some((_, target)) => match packed_module(&path, &target, data_start) {
                Some(module) => listing.modules.push(module),
                None => listing.unresolved_links.push(path.clone()),
            },
            None => listing.unresolved_links.push(path.clone()),
        }
    }
    Some(listing)
}

/// Read where a file entry's bytes lie, the module listed under the given inner path. Gives none
/// for an entry of another shape.
fn packed_module(inner: &str, entry: &Value, data_start: u64) -> Option<PackedModule> {
    let offset: u64 = entry.get("offset")?.as_text()?.parse().ok()?;
    let size = match entry.get("size")? {
        Value::Integer(size) => u64::try_from(size).ok()?,
        _ => return None,
    };
    Some(PackedModule { inner: inner.to_string(), start: data_start.checked_add(offset)?, size })
}

fn is_javascript(name: &str) -> bool {
    let lowered = name.to_lowercase();
    JS_SUFFIXES.iter().any(|suffix| lowered.ends_with(suffix))
}
