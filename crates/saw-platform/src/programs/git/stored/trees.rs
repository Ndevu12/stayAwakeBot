//! Reads tree objects in one batch and splits each into its entries.

use std::collections::HashMap;

use saw_utils::numbers::int_from_text;

use crate::programs::git::object_batch::batch_objects;
use crate::programs::git::own_view::OwnView;
use crate::programs::git::stored::EntryType;

/// One entry of a tree: its mode, its name and the id it points at.
pub type TreeEntry = (Vec<u8>, Vec<u8>, String);

const TYPE_MASK: u32 = 0o170000;
const TREE_TYPE: u32 = 0o040000;

/// What a tree entry's mode makes of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Tree,
    Stored(EntryType),
    Unknown,
}

/// Read a tree entry's mode for the object type git gives it, reading its number the way Python's
/// `int(mode, 8)` reads bytes. Takes the mode field. Returns the type, or `Unknown` for a mode that
/// names no type git records.
pub fn entry_kind(mode: &[u8]) -> EntryKind {
    let read = std::str::from_utf8(mode).ok().filter(|text| text.is_ascii()).and_then(|text| int_from_text(text, 8).ok());
    let Some(number) = read else { return EntryKind::Unknown };
    match number.low_32_bits() & TYPE_MASK {
        TREE_TYPE => EntryKind::Tree,
        masked => EntryType::from_bits(masked).map_or(EntryKind::Unknown, EntryKind::Stored),
    }
}

/// Split a tree object into its entries. Takes the object's body and the length in bytes of the
/// ids it holds. Returns each entry's mode, name and id, and whether they parsed to the end.
pub fn tree_entries(body: &[u8], id_bytes: usize) -> (Vec<TreeEntry>, bool) {
    let mut entries = Vec::new();
    let mut at = 0;
    while at < body.len() {
        let Some(space) = body[at..].iter().position(|byte| *byte == b' ').map(|offset| at + offset) else { break };
        let Some(nul) = body[space + 1..].iter().position(|byte| *byte == 0).map(|offset| space + 1 + offset) else { break };
        if nul + 1 + id_bytes > body.len() {
            break;
        }
        let id: String = body[nul + 1..nul + 1 + id_bytes].iter().map(|byte| format!("{byte:02x}")).collect();
        entries.push((body[at..space].to_vec(), body[space + 1..nul].to_vec(), id));
        at = nul + 1 + id_bytes;
    }
    (entries, at == body.len())
}

/// Read tree objects in one batch. Takes the view and the ids. Returns each one's entries, and
/// whether every id asked for was read whole.
pub fn read_trees(view: &OwnView, ids: &[String]) -> (HashMap<String, Vec<TreeEntry>>, bool) {
    if ids.is_empty() {
        return (HashMap::new(), true);
    }
    let Some(raw) = view.fed(&["cat-file", "--batch"], ids.join("\n").into_bytes()) else { return (HashMap::new(), false) };
    let mut out = HashMap::new();
    let mut complete = true;
    for (oid, kind, body, whole) in batch_objects(&raw) {
        if !whole || kind != "tree" {
            complete = false;
            continue;
        }
        let (entries, ended) = tree_entries(&body, oid.len() / 2);
        out.insert(oid, entries);
        complete = complete && ended;
    }
    let all = out.len() == ids.len();
    (out, complete && all)
}
