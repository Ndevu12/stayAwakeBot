//! Removes an entry and everything under it on one volume, never following a link and never entering
//! a folder on another volume, at any depth, through the system calls it is given.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

/// What an entry itself is, never what a link at its name points to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryFacts {
    pub volume: u64,
    /// The entry's number on its volume, which with the volume names it.
    pub index: u64,
    /// A link, a junction or any other entry that points elsewhere.
    pub is_link: bool,
    pub is_folder: bool,
}

impl EntryFacts {
    /// Tell whether two looks saw the same entry.
    pub fn same_entry(&self, other: &EntryFacts) -> bool {
        (self.volume, self.index) == (other.volume, other.index)
    }
}

/// The system calls a removal on one volume makes.
pub trait VolumeEntries {
    /// A folder held open, against anyone renaming or deleting it, until dropped.
    type Held;
    /// Look at an entry itself.
    fn look_at(&self, path: &Path) -> io::Result<EntryFacts>;
    /// Hold a folder open with the right to delete it, refusing a link, and tell what is held.
    fn hold_folder(&self, path: &Path) -> io::Result<(Self::Held, EntryFacts)>;
    /// List a held folder's entries through its handle.
    fn names(&self, folder: &Self::Held) -> io::Result<Vec<OsString>>;
    /// Delete a held folder, and its name at once.
    fn delete_held(&self, folder: &Self::Held, path: &Path) -> io::Result<()>;
    /// Delete a file, link or junction itself. True when it is gone.
    fn delete_entry(&self, path: &Path) -> bool;
}

/// A folder being emptied: its path, its handle, and the entries still to remove.
struct Level<H> {
    path: PathBuf,
    held: H,
    left: std::vec::IntoIter<OsString>,
    complete: bool,
}

enum Visit<H> {
    Finished(bool),
    Entered(Level<H>),
}

fn visit<E: VolumeEntries>(entries: &E, path: PathBuf, volume: u64) -> Visit<E::Held> {
    let found = match entries.look_at(&path) {
        Ok(found) => found,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Visit::Finished(true),
        Err(_) => return Visit::Finished(false),
    };
    if found.is_link || !found.is_folder {
        return Visit::Finished(entries.delete_entry(&path));
    }
    if found.volume != volume {
        return Visit::Finished(false);
    }
    let Ok((held, opened)) = entries.hold_folder(&path) else { return Visit::Finished(false) };
    if opened.is_link || !opened.is_folder || !opened.same_entry(&found) {
        return Visit::Finished(false);
    }
    let Ok(names) = entries.names(&held) else { return Visit::Finished(false) };
    Visit::Entered(Level { path, held, left: names.into_iter(), complete: true })
}

/// Remove an entry and everything under it on a volume: a link or junction itself, never what it
/// points to, and never a folder on another volume or one that changed between a look and its
/// opening. Every folder on the way stays held until it is emptied. True when the entry is gone.
pub fn remove_on_one_volume<E: VolumeEntries>(entries: &E, path: &Path, volume: u64) -> bool {
    let mut levels = match visit(entries, path.to_path_buf(), volume) {
        Visit::Finished(removed) => return removed,
        Visit::Entered(level) => vec![level],
    };
    loop {
        let top = levels.last_mut().expect("a level");
        if let Some(child) = top.left.next() {
            match visit(entries, top.path.join(child), volume) {
                Visit::Finished(removed) => top.complete &= removed,
                Visit::Entered(level) => levels.push(level),
            }
            continue;
        }
        let done = levels.pop().expect("a level");
        let removed = done.complete && entries.delete_held(&done.held, &done.path).is_ok();
        drop(done.held);
        match levels.last_mut() {
            None => return removed,
            Some(parent) => parent.complete &= removed,
        }
    }
}
