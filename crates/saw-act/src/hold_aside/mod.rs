//! Moves whatever is where a denial goes aside, to a name beside it in the same folder, and puts it
//! back, each move read back.

mod hold_record;

use std::fs::{self, File, Metadata};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use saw_model::host_denials::{HELD_ASIDE_MARK, PutBack};
use saw_platform::files::marked_beside;
use saw_platform::host_denial::{HostRights, clear_immutable_with, held_by_with, immutable_with};
use saw_platform::sandbox::write::{hold_entry, rename_beside};
use saw_utils::local_time::Now;

use crate::marked_name::free_name;

const NOT_RECORDED: &str = "the record of what saw moved aside could not be written";

const KIND_BITS: u32 = 0o170_000;
const FOLDER: u32 = 0o040_000;
const REGULAR_FILE: u32 = 0o100_000;

/// What was at a location when it was looked at: its device, inode, kind and when it last changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    pub device: u64,
    pub inode: u64,
    pub kind: u32,
    pub changed: i128,
}

impl Seen {
    /// Tell whether another sighting is this object, whatever changed in it.
    pub fn is_the_same_object(&self, other: Option<&Seen>) -> bool {
        other.is_some_and(|other| (self.device, self.inode, self.kind) == (other.device, other.inode, other.kind))
    }
}

fn seen(found: &Metadata) -> Seen {
    let changed = i128::from(found.ctime()) * 1_000_000_000 + i128::from(found.ctime_nsec());
    Seen { device: found.dev(), inode: found.ino(), kind: found.mode() & KIND_BITS, changed }
}

/// Return what is at a path itself, never a link's target, or none for nothing there.
pub fn seen_at(path: &Path) -> Option<Seen> {
    fs::symlink_metadata(path).ok().map(|found| seen(&found))
}

/// What is at a location, looked at once, and held open for a folder or a regular file.
#[derive(Debug)]
pub struct Held {
    pub seen: Seen,
    opened: Option<File>,
}

/// Look at what is at a path and hold it, or none for nothing there or a different entry opened.
pub fn hold(path: &Path) -> Option<Held> {
    let first = seen_at(path)?;
    if first.kind != FOLDER && first.kind != REGULAR_FILE {
        return Some(Held { seen: first, opened: None });
    }
    let opened = File::from(hold_entry(path, first.kind == FOLDER).ok()?);
    let found = seen(&opened.metadata().ok()?);
    found.is_the_same_object(seen_at(path).as_ref()).then_some(Held { seen: found, opened: Some(opened) })
}

/// Tell whether a path still names what is held, by its open entry or by every field seen.
fn still(path: &Path, held: &Held) -> bool {
    let here = seen_at(path);
    match &held.opened {
        None => here == Some(held.seen),
        Some(opened) => opened.metadata().is_ok_and(|found| seen(&found).is_the_same_object(here.as_ref())),
    }
}

/// Where what was at a location went, if anywhere, whether something else was found moved, and why
/// nothing was moved when its record could not be written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Moved {
    pub held: Option<PathBuf>,
    pub mismatch: bool,
    pub not_recorded: Option<String>,
}

/// Rename what is held at a path to a free name beside it, noted first in `record`, clearing a
/// foreign immutable flag for the administrator.
pub fn move_aside(path: &Path, held: &Held, now: &Now, rights: &HostRights<'_>, record: &Path) -> Moved {
    if !still(path, held) {
        return Moved::default();
    }
    if rights.privileged && held_by_with(path, rights.environment, rights.run).is_none() && immutable_with(path, rights.run) {
        clear_immutable_with(path, rights.run);
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else { return Moved::default() };
    let Some(aside) = free_name(path, HELD_ASIDE_MARK, now.utc_microseconds) else { return Moved::default() };
    if !held.seen.is_the_same_object(seen_at(path).as_ref()) {
        return Moved::default();
    }
    let target = parent.join(&aside);
    if !hold_record::note(record, path, &target, &held.seen) {
        return Moved { not_recorded: Some(NOT_RECORDED.into()), ..Moved::default() };
    }
    if rename_beside(parent, name, &aside).is_err() {
        hold_record::forget(record, path, &target, &held.seen);
        return Moved::default();
    }
    let arrived = if held.opened.is_some() { still(&target, held) } else { held.seen.is_the_same_object(seen_at(&target).as_ref()) };
    if arrived {
        return Moved { held: Some(target), ..Moved::default() };
    }
    let _ = rename_beside(parent, &aside, name);
    hold_record::forget(record, path, &target, &held.seen);
    Moved { mismatch: true, ..Moved::default() }
}

/// Rename what was moved aside back to its free location, and tell whether it reads back there.
pub fn put_back_this(path: &Path, held_at: &Path, seen_then: &Seen) -> bool {
    if !seen_then.is_the_same_object(seen_at(held_at).as_ref()) {
        return false;
    }
    let (Some(parent), Some(name), Some(aside)) = (path.parent(), path.file_name(), held_at.file_name()) else { return false };
    rename_beside(parent, aside, name).is_ok() && seen_then.is_the_same_object(seen_at(path).as_ref())
}

/// Rename what `record` names as last moved aside from a location back to it, unless `keeps_aside`
/// keeps it. Entries beside it the record does not name stay.
pub fn put_back(path: &Path, keeps_aside: &dyn Fn(&Path) -> io::Result<bool>, record: &Path) -> PutBack {
    let Ok(listed) = marked_beside(path, HELD_ASIDE_MARK) else { return PutBack::NotPutBack };
    if listed.is_empty() {
        return PutBack::NothingHeld;
    }
    let Some(recorded) = hold_record::held_from(record, path) else { return PutBack::NotPutBack };
    let Some((newest, seen_then)) = recorded.into_iter().filter(|(held, _)| listed.contains(held)).last() else { return PutBack::NotPutBack };
    if fs::symlink_metadata(path).is_ok() {
        return PutBack::PathTaken;
    }
    match keeps_aside(&newest) {
        Ok(true) => return PutBack::KeptAside,
        Ok(false) => {}
        Err(_) => return PutBack::NotPutBack,
    }
    if !put_back_this(path, &newest, &seen_then) {
        return PutBack::NotPutBack;
    }
    hold_record::forget(record, path, &newest, &seen_then);
    PutBack::PutBack
}
