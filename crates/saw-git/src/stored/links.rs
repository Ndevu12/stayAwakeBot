//! Finds the paths a history stores a symlink at, and reads the target each one names.

use std::collections::{BTreeMap, BTreeSet};

use saw_utils::program_text::{split_lines, words};

use crate::object_batch::batch_objects;
use crate::calls::{CAT_FILE_BATCH, CAT_FILE_BATCH_CHECK};
use crate::own_view::OwnView;
use crate::stored::{EntryType, stored_entries};

pub const MAX_LINK_TARGET_BYTES: u64 = 4096;

/// Read the target each stored symlink blob names. Takes the view and the blob ids. Returns each
/// readable id mapped to its target, and whether every id was read.
pub fn link_targets(view: &OwnView, oids: &[String]) -> (BTreeMap<String, String>, bool) {
    let wanted: BTreeSet<&str> = oids.iter().map(String::as_str).collect();
    if wanted.is_empty() {
        return (BTreeMap::new(), true);
    }
    let asked: Vec<&str> = wanted.iter().copied().collect();
    let Some(sized) = view.fed(CAT_FILE_BATCH_CHECK.call(), asked.join("\n").into_bytes()) else { return (BTreeMap::new(), false) };
    let text = String::from_utf8_lossy(&sized);
    let mut readable: Vec<&str> = Vec::new();
    for line in split_lines(&text) {
        let parts = words(line);
        let small = parts.len() >= 3
            && !parts[2].is_empty()
            && parts[2].bytes().all(|byte| byte.is_ascii_digit())
            && parts[2].parse::<u64>().is_ok_and(|size| size <= MAX_LINK_TARGET_BYTES);
        if small && parts[1] == "blob" {
            readable.push(parts[0]);
        }
    }
    let Some(raw) = view.fed(CAT_FILE_BATCH.call(), readable.join("\n").into_bytes()) else { return (BTreeMap::new(), false) };
    let mut text_of = BTreeMap::new();
    let mut complete = true;
    for (oid, kind, body, whole) in batch_objects(&raw) {
        if !whole || kind != "blob" {
            complete = false;
            continue;
        }
        let target = body.split(|byte| *byte == 0).next().unwrap_or_default();
        text_of.insert(oid, String::from_utf8_lossy(target).into_owned());
    }
    let all = text_of.len() == wanted.len();
    (text_of, complete && all)
}

/// Search a repository's reachable history for the paths it stores a symlink at. Takes the view, a
/// bound on the trees visited and whether the read must stay local. Returns those paths, in the
/// order the walk met them, with the blob ids stored there, and whether the whole history was read.
pub fn stored_as_links(view: &OwnView, limit: usize, offline: bool) -> (Vec<(String, BTreeSet<String>)>, bool) {
    let (at_path, complete) = stored_entries(view, limit, offline);
    let links = at_path
        .into_iter()
        .filter(|(_, entries)| entries.iter().any(|(_, kind)| *kind == EntryType::Link))
        .map(|(path, entries)| (path, entries.into_iter().filter(|(_, kind)| *kind == EntryType::Link).map(|(sha, _)| sha).collect()))
        .collect();
    (links, complete)
}

/// Read the target stored at each path a repository's history holds a symlink at. Takes the view, a
/// bound on the trees visited and whether the read must stay local. Returns those paths, in the
/// order the walk met them, with the targets stored there, and whether every one was established.
pub fn stored_link_targets(view: &OwnView, limit: usize, offline: bool) -> (Vec<(String, Vec<String>)>, bool) {
    let (at_path, complete) = stored_as_links(view, limit, offline);
    if at_path.is_empty() {
        return (Vec::new(), complete);
    }
    let every_sha: Vec<String> = at_path.iter().flat_map(|(_, shas)| shas.iter().cloned()).collect();
    let (text_of, read_all) = link_targets(view, &every_sha);
    if text_of.is_empty() && !read_all {
        return (Vec::new(), false);
    }
    let mut out = Vec::new();
    let mut every = true;
    for (rel, shas) in at_path {
        let raws: Vec<String> = shas.iter().filter_map(|sha| text_of.get(sha).cloned()).collect();
        every = every && raws.len() == shas.len();
        if !raws.is_empty() {
            out.push((rel, raws));
        }
    }
    (out, complete && every && read_all)
}
