//! Reads git's listings of a tree, of the index, and of the file details the index records.

use std::collections::BTreeMap;
use std::path::PathBuf;

/// Which listing an entry is read from: a tree's (mode, kind, id) or the index's (mode, id, stage).
pub(crate) enum Listing {
    Tree,
    Index,
}

/// The fields of one listed entry: its mode, its object id, and its stage in the index ("0" for a tree).
pub(crate) type Entry = (Vec<u8>, Vec<u8>, Vec<u8>);

const STAT_FIELDS: [&str; 8] = ["ctime", "mtime", "dev", "ino", "uid", "gid", "size", "flags"];

/// Read the entries of a `-z` listing by path, None for a record git did not write as listed.
pub(crate) fn entries(listed: &[u8], listing: Listing) -> Option<BTreeMap<Vec<u8>, Entry>> {
    let mut found = BTreeMap::new();
    for record in listed.split(|byte| *byte == 0).filter(|record| !record.is_empty()) {
        let tab = record.iter().position(|byte| *byte == b'\t')?;
        let fields: Vec<&[u8]> = record[..tab].split(|byte| *byte == b' ').collect();
        let [mode, second, third] = fields.as_slice() else { return None };
        let entry = match listing {
            Listing::Tree => (mode.to_vec(), third.to_vec(), b"0".to_vec()),
            Listing::Index => (mode.to_vec(), second.to_vec(), third.to_vec()),
        };
        found.insert(record[tab + 1..].to_vec(), entry);
    }
    Some(found)
}

/// Read the file details the index records for each path from `ls-files --stage --debug -z`.
pub(crate) fn recorded_stats(listed: &[u8]) -> BTreeMap<Vec<u8>, BTreeMap<String, String>> {
    let mut stats = BTreeMap::new();
    let mut chunks = listed.split(|byte| *byte == 0);
    let mut header = chunks.next().unwrap_or_default().to_vec();
    for chunk in chunks {
        let lines: Vec<&[u8]> = chunk.split(|byte| *byte == b'\n').collect();
        let mut fields = BTreeMap::new();
        let mut rest = lines.len();
        for (at, line) in lines.iter().enumerate() {
            let found = if line.starts_with(b"  ") { stat_fields(line) } else { Vec::new() };
            if found.is_empty() {
                rest = at;
                break;
            }
            fields.extend(found);
        }
        if let Some(tab) = header.iter().position(|byte| *byte == b'\t').filter(|tab| tab + 1 < header.len()) {
            stats.insert(header[tab + 1..].to_vec(), fields);
        }
        header = lines[rest..].join(&b'\n');
    }
    stats
}

fn stat_fields(line: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(line);
    let words: Vec<&str> = text.split([' ', '\t']).filter(|word| !word.is_empty()).collect();
    words
        .windows(2)
        .filter_map(|pair| {
            let name = pair[0].strip_suffix(':')?;
            STAT_FIELDS.contains(&name).then(|| (name.to_string(), pair[1].to_string()))
        })
        .collect()
}

/// Turn a path git listed into one the system opens, None where the system cannot name it.
pub(crate) fn native_path(listed: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(listed)))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(listed.to_vec()).ok().map(PathBuf::from)
    }
}
