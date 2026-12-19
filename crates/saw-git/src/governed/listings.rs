//! Reads the listings a replay asks git for: index entries, refs and settings, and writes index
//! entries back in git's input form.

use std::collections::BTreeMap;

/// One index entry: its mode, its object id and its stage.
pub type IndexEntry = (Vec<u8>, Vec<u8>, Vec<u8>);
/// Each path's index entries, by stage.
pub type IndexEntries = BTreeMap<Vec<u8>, Vec<IndexEntry>>;
/// One setting: its key in git's listing, and its value, None for a key written with no value.
pub type Setting = (String, Option<String>);

/// Read `ls-files -s -z` output into each path's entries, ordered by stage.
pub fn index_entries(listing: &[u8]) -> Option<IndexEntries> {
    let mut entries = IndexEntries::new();
    for record in listing.split(|byte| *byte == 0).filter(|record| !record.is_empty()) {
        let tab = record.iter().position(|byte| *byte == b'\t').unwrap_or(record.len());
        let fields: Vec<&[u8]> = record[..tab].split(|byte| *byte == b' ').collect();
        let [mode, id, stage] = fields.as_slice() else { return None };
        let path = record.get(tab + 1..).unwrap_or_default().to_vec();
        entries.entry(path).or_default().push((mode.to_vec(), id.to_vec(), stage.to_vec()));
    }
    for found in entries.values_mut() {
        found.sort_by(|one, other| one.2.cmp(&other.2));
    }
    Some(entries)
}

/// Write `update-index -z --index-info` records that set each path to its entries.
pub fn index_lines<'a>(entries: &IndexEntries, paths: impl IntoIterator<Item = &'a Vec<u8>>, zero: &[u8]) -> Vec<u8> {
    let mut lines = Vec::new();
    for path in paths {
        lines.extend_from_slice(b"0 ");
        lines.extend_from_slice(zero);
        lines.push(b'\t');
        lines.extend_from_slice(path);
        lines.push(0);
        for (mode, id, stage) in entries.get(path).map(Vec::as_slice).unwrap_or_default() {
            lines.extend([mode.as_slice(), b" ", id, b" ", stage, b"\t", path, b"\0"].concat());
        }
    }
    lines
}

/// Give the id of no object in an object format.
pub fn zero_id(object_format: &str) -> Vec<u8> {
    vec![b'0'; if object_format == "sha256" { 64 } else { 40 }]
}

/// Read `for-each-ref --format=%(objectname) %(refname) %(symref)` output into the refs by name
/// and the symbolic refs by name with what each names, every name kept byte for byte.
pub fn refs_listed(listed: &[u8]) -> (BTreeMap<Vec<u8>, String>, BTreeMap<Vec<u8>, Vec<u8>>) {
    let (mut refs, mut symbolic) = (BTreeMap::new(), BTreeMap::new());
    for line in listed.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let (id, rest) = at_the_first_space(line);
        let (name, target) = at_the_first_space(rest);
        if !target.is_empty() {
            symbolic.insert(name.to_vec(), target.to_vec());
        } else if !id.is_empty() && !name.is_empty() {
            refs.insert(name.to_vec(), String::from_utf8_lossy(id).into_owned());
        }
    }
    (refs, symbolic)
}

/// Split bytes at their first space, the second part empty when there is none.
fn at_the_first_space(bytes: &[u8]) -> (&[u8], &[u8]) {
    match bytes.iter().position(|byte| *byte == b' ') {
        Some(at) => (&bytes[..at], &bytes[at + 1..]),
        None => (bytes, &[]),
    }
}

/// Read the settings `git config --null --get-regexp` lists, in git's order.
pub fn listed_settings(listed: &[u8]) -> Vec<Setting> {
    String::from_utf8_lossy(listed)
        .split('\0')
        .filter_map(|entry| {
            let (key, value) = match entry.split_once('\n') {
                Some((key, value)) => (key, Some(value.to_string())),
                None => (entry, None),
            };
            (!key.is_empty()).then(|| (key.to_string(), value))
        })
        .collect()
}

/// Tell whether two setting keys name one setting, their section and name read without case.
pub fn same_key(one: &str, other: &str) -> bool {
    let split = |key: &str| {
        let (section, rest) = key.split_once('.').unwrap_or((key, ""));
        let (subsection, name) = rest.rsplit_once('.').unwrap_or(("", rest));
        (section.to_ascii_lowercase(), subsection.to_string(), name.to_ascii_lowercase())
    };
    split(one) == split(other)
}

/// The settings a command sees: those it gives git itself, then its repository's, then the
/// operator's own.
#[derive(Debug, Clone, Default)]
pub struct SettingsSeen {
    pub given: Vec<Setting>,
    pub folder: Vec<Setting>,
    pub operator: Vec<Setting>,
}

impl SettingsSeen {
    /// Read a setting from the first of them that sets it: None when none does, else its last value
    /// there, None for a key set with no value.
    pub fn read(&self, key: &str) -> Option<Option<String>> {
        [&self.given, &self.folder, &self.operator].into_iter().find_map(|listed| listed.iter().rev().find(|(name, _)| same_key(name, key)).map(|(_, value)| value.clone()))
    }
}
