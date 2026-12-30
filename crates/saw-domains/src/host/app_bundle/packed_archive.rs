//! Lists the JavaScript modules packed inside an application's archive, the `app.asar` an Electron
//! application ships its code in, with where each module's bytes lie in the archive.

use std::io::{Read, Seek, SeekFrom};

use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

/// The longest archive index read.
const MAX_INDEX_BYTES: u32 = 64 * 1024 * 1024;
/// How many modules of one archive are listed.
const MAX_MODULES: usize = 20_000;
const JS_SUFFIXES: [&str; 3] = [".js", ".mjs", ".cjs"];

/// One module packed in an archive: its path inside, where its bytes start and how many there are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedModule {
    pub inner: String,
    pub start: u64,
    pub size: u64,
}

/// List the JavaScript modules an archive holds in itself, leaving out those kept beside it
/// unpacked. Gives none when its index cannot be read.
pub fn packed_modules(archive: &mut (impl Read + Seek)) -> Option<Vec<PackedModule>> {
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
    let mut modules = Vec::new();
    listed(&index, "", 8 + u64::from(index_size), &mut modules)?;
    Some(modules)
}

/// Add each module a folder of the index holds, at any depth. Gives none for an index of a shape no
/// archive has.
fn listed(folder: &Value, path: &str, data_start: u64, modules: &mut Vec<PackedModule>) -> Option<()> {
    for (name, entry) in folder.get("files")?.as_map()?.iter() {
        let inner = format!("{path}{}", name.as_text_replacing_surrogates()?);
        if entry.get("files").is_some() {
            listed(&entry, &format!("{inner}/"), data_start, modules)?;
            continue;
        }
        let lowered = inner.to_lowercase();
        if matches!(entry.get("unpacked"), Some(Value::Bool(true))) || !JS_SUFFIXES.iter().any(|suffix| lowered.ends_with(suffix)) {
            continue;
        }
        if modules.len() >= MAX_MODULES {
            return Some(());
        }
        let offset: u64 = entry.get("offset")?.as_text()?.parse().ok()?;
        let size = match entry.get("size")? {
            Value::Integer(size) => u64::try_from(size).ok()?,
            _ => return None,
        };
        modules.push(PackedModule { inner, start: data_start.checked_add(offset)?, size });
    }
    Some(())
}
