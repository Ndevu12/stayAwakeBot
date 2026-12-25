//! Writes what a replayed command changes beside the files and the index: the refs, HEAD, the
//! operation state it removed, the stash's log, `ORIG_HEAD` and the like, `FETCH_HEAD`, and the
//! upstream of each branch it created.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::write::{self, AtALink, Mode};

use super::{LEFT_PART_WAY, Written};
use crate::attributes::regular_file;
use crate::calls::{REV_PARSE_COMMON_DIR, UPDATE_REFS};
use crate::governed::upstreams::write_upstreams;
use crate::governed::written::native;
use crate::governed::{LARGEST_STATE_FILE, fed, output_of, succeeded};
use crate::{Git, Request};

const REMOVABLE_STATE: [&str; 8] = ["MERGE_HEAD", "MERGE_MSG", "MERGE_MODE", "SQUASH_MSG", "AUTO_MERGE", "CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD"];
const PSEUDO_REFS: [&str; 2] = ["ORIG_HEAD", "AUTO_MERGE"];

/// Write HEAD and the state files after the files, the refs and the index are in place.
pub(super) fn finish(git: &Git, result: &Written) -> Result<(), &'static str> {
    let head = result.head_after.trim();
    if !head.is_empty() && head != result.head_before.trim() && !replaced(&result.git_dir.join("HEAD"), format!("{head}\n").as_bytes()) {
        return Err(LEFT_PART_WAY);
    }
    let mut removed: Vec<&str> = result.state_removed.iter().map(String::as_str).filter(|name| REMOVABLE_STATE.contains(name)).collect();
    removed.extend(result.pseudo_refs.iter().filter(|(name, named)| PSEUDO_REFS.contains(&name.as_str()) && named.is_empty()).map(|(name, _)| name.as_str()));
    for name in removed {
        match write::remove_file(&result.git_dir.join(name)) {
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(LEFT_PART_WAY),
            _ => {}
        }
    }
    if let Some(log) = &result.stash_log
        && !common_dir(git, &result.top).is_some_and(|common| replaced(&common.join("logs").join("refs").join("stash"), log))
    {
        return Err(LEFT_PART_WAY);
    }
    for (name, named) in &result.pseudo_refs {
        if PSEUDO_REFS.contains(&name.as_str()) && is_object_id(named) && !replaced(&result.git_dir.join(name), format!("{named}\n").as_bytes()) {
            return Err(LEFT_PART_WAY);
        }
    }
    if let Some(fetch_head) = &result.fetch_head
        && !replaced(&result.git_dir.join("FETCH_HEAD"), fetch_head)
    {
        return Err(LEFT_PART_WAY);
    }
    if !write_upstreams(git, &result.top, &result.upstreams) {
        return Err(LEFT_PART_WAY);
    }
    Ok(())
}

/// Apply every (ref, new, old) in one transaction, each while the ref is still at its old value,
/// an empty new value deleting and an empty old one requiring no ref. Tells whether all applied.
pub(crate) fn update_refs(git: &Git, top: &Path, changes: &[(String, String, String)]) -> bool {
    if changes.is_empty() {
        return true;
    }
    let lines: String = changes.iter().map(|(name, new, old)| match (new.is_empty(), old.is_empty()) {
        (true, _) => format!("option no-deref\ndelete {name} {old}\n"),
        (false, true) => format!("option no-deref\ncreate {name} {new}\n"),
        (false, false) => format!("option no-deref\nupdate {name} {new} {old}\n"),
    }).collect();
    succeeded(git, &fed(top, UPDATE_REFS.call(), lines.into_bytes()))
}

/// Tell whether text is a full object id.
pub(super) fn is_object_id(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// List the objects the lines of a new `FETCH_HEAD` name that the folder's own lacks.
pub(super) fn named_in_fetch_head(fetch_head: Option<&[u8]>, held: &[u8]) -> Vec<String> {
    let kept: Vec<&[u8]> = lines(held);
    lines(fetch_head.unwrap_or_default()).into_iter().filter(|line| !kept.contains(line))
        .map(|line| String::from_utf8_lossy(line.split(|byte| *byte == b'\t').next().unwrap_or_default()).into_owned())
        .filter(|named| is_object_id(named)).collect()
}

/// Read a state file without following a link, empty when it cannot be read.
pub(super) fn read_state_file(path: &Path) -> Vec<u8> {
    regular_file(path, LARGEST_STATE_FILE).unwrap_or_default()
}

/// Split bytes at each line ending, `\n`, `\r\n` or `\r`.
fn lines(data: &[u8]) -> Vec<&[u8]> {
    let mut found = Vec::new();
    let (mut start, mut at) = (0, 0);
    while at < data.len() {
        if matches!(data[at], b'\n' | b'\r') {
            found.push(&data[start..at]);
            at += if data[at] == b'\r' && data.get(at + 1) == Some(&b'\n') { 2 } else { 1 };
            start = at;
        } else {
            at += 1;
        }
    }
    if start < data.len() {
        found.push(&data[start..]);
    }
    found
}

/// Find the folder's common git directory, None for one the system cannot name.
fn common_dir(git: &Git, top: &Path) -> Option<PathBuf> {
    let found = output_of(git, &Request::new(Some(top), REV_PARSE_COMMON_DIR.call())).unwrap_or_default();
    let named = found.trim_ascii();
    if named.is_empty() { Some(top.join(".git")) } else { native(named) }
}

/// Replace a file's bytes in one step through `<name>.saw` beside it, making its folder first.
/// Tells whether it was replaced.
fn replaced(path: &Path, data: &[u8]) -> bool {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|name| name.to_str())) else { return false };
    let staged = format!("{name}.saw");
    write::make_folder(parent, None).is_ok()
        && write::replace(&parent.join(&staged), data, Mode::AsAPlainWrite, AtALink::Replace).is_ok()
        && write::rename_in(parent, &staged, name).is_ok()
}
