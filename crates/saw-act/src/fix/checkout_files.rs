//! Writes the entries a commit stores into a fix's folder, and lists the index entries that differ from them now.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use saw_git::Git;
use saw_git::governed::written::windows_can_hold;
use saw_git::history::GitRepo;
use saw_git::history::object_hash::names_blob;
use saw_git::history::reads::ObjectReads;
use saw_git::working_tree::listed_entries::{Entries, blob, path_key};
use saw_git::working_tree::saved_branch::store_blob;
use saw_platform::files::path_of_text;
use saw_platform::os_text::os_text;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::remediation::changes::ROLLBACK_DIR;

/// The mode a link is stored under.
pub(super) const LINK: &str = "120000";
/// The mode a submodule is stored under.
pub(super) const SUBMODULE: &str = "160000";
/// The longest link target read with every other one, and the most bytes they may take together.
const LONGEST_LINK_BYTES: u64 = 1 << 12;
const MOST_LINK_BYTES: u64 = 1 << 24;

/// Tell whether a stored path stays below a checkout and outside its git folder, under a name the system can hold.
fn stays_in_a_checkout(path: &SurrogateText) -> bool {
    let path = path.with_surrogates_replaced();
    let holds = |part: &str| !matches!(part.to_lowercase().as_str(), "" | "." | ".." | ".git" | "git~1");
    path.split('/').all(holds) && (!cfg!(windows) || windows_can_hold(path.as_bytes()))
}

/// The place of a stored path in a folder, None for a name no file can carry.
pub(super) fn place_in(folder: &Path, path: &SurrogateText) -> Option<PathBuf> {
    path_of_text(path).map(|named| folder.join(named))
}

/// The name git stores a path below a folder under, None for a path elsewhere.
pub(super) fn stored_name(folder: &Path, path: &Path) -> Option<SurrogateText> {
    let name = os_text(path.strip_prefix(folder).ok()?.as_os_str());
    Some(if cfg!(windows) { name.view().replace('\\', "/") } else { name })
}

/// Write one stored entry in its place, refusing a file whose name a link holds.
#[cfg(unix)]
fn write_entry(at: &Path, bytes: &[u8], mode: &str) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    if mode == LINK {
        return std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(bytes), at);
    }
    if at.is_symlink() {
        return Err(std::io::ErrorKind::AlreadyExists.into());
    }
    fs::write(at, bytes)?;
    if mode == "100755" {
        fs::set_permissions(at, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Write one stored entry in its place.
#[cfg(not(unix))]
fn write_entry(at: &Path, bytes: &[u8], _mode: &str) -> std::io::Result<()> {
    fs::write(at, bytes)
}

/// Each file and link a commit stores, in path order: its path, mode and blob id. Submodules are left out.
fn stored_files(stored: &Entries) -> impl Iterator<Item = (&SurrogateText, &str, &str)> {
    stored.iter().filter_map(|(path, listed)| listed.first().filter(|(mode, _)| mode != SUBMODULE).map(|(mode, object)| (path, mode.as_str(), object.as_str())))
}

/// Make the folders of a commit's files in a new folder and write the `wanted` ones: all at once, or one by one when that does not give every file exactly. None when one could not be read or written.
pub(super) fn folder_of_stored_files(git: &Git, scratch: &Scratch, repo: &Path, stored: &Entries, wanted: &Entries) -> Option<PathBuf> {
    if !stored_files(stored).all(|(path, ..)| stays_in_a_checkout(path)) {
        return None;
    }
    [write_all_at_once, write_one_by_one].into_iter().find_map(|write| {
        let folder = scratch.new_dir("the fix worktree", None).ok()?;
        let written = make_folders(&folder, stored).and_then(|()| write(git, repo, &folder, wanted));
        if written.is_none() {
            scratch.release_path(&folder);
        }
        written.map(|()| folder)
    })
}

fn make_folders(folder: &Path, stored: &Entries) -> Option<()> {
    stored_files(stored).try_for_each(|(path, ..)| fs::create_dir_all(place_in(folder, path)?.parent()?).ok())
}

/// Write each stored file in path order, with one git process each. Where the disk holds two paths as one, the last is kept.
fn write_one_by_one(git: &Git, repo: &Path, folder: &Path, stored: &Entries) -> Option<()> {
    stored_files(stored).try_for_each(|(path, mode, object)| write_entry(&place_in(folder, path)?, &blob(git, repo, object)?, mode).ok())
}

/// Write every stored file with one git process for the links and one for the rest. None when a path is taken or a blob does not come as its id names it.
fn write_all_at_once(git: &Git, repo: &Path, folder: &Path, stored: &Entries) -> Option<()> {
    let (mut targets, mut files): (BTreeMap<&str, Vec<u8>>, BTreeMap<&str, Vec<(PathBuf, &str)>>) = Default::default();
    let links = stored_files(stored).filter(|(_, mode, _)| made_as_a_link(mode)).map(|(.., object)| object).collect();
    read_each(git, repo, &links, (LONGEST_LINK_BYTES, MOST_LINK_BYTES), &mut |object, target| targets.insert(*links.get(object)?, target.to_vec()).map_or(Some(()), |_| None))?;
    for (path, mode, object) in stored_files(stored) {
        let at = place_in(folder, path)?;
        if made_as_a_link(mode) {
            write_entry(&at, targets.get(object)?, mode).ok()?;
        } else {
            fs::File::create_new(&at).ok()?;
            files.entry(object).or_default().push((at, mode));
        }
    }
    read_each(git, repo, &files.keys().copied().collect(), (u64::MAX, u64::MAX), &mut |object, content| {
        files.get(object)?.iter().try_for_each(|(at, mode)| write_entry(at, content, mode).ok())
    })
}

/// Hand each blob to a visitor from one git process. None when one is missing, over the limits or does not have the content its id names, or the visitor gives none.
fn read_each(git: &Git, repo: &Path, blobs: &BTreeSet<&str>, (largest, total): (u64, u64), visit: &mut dyn FnMut(&str, &[u8]) -> Option<()>) -> Option<()> {
    let asked: Vec<String> = blobs.iter().map(|object| object.to_string()).collect();
    let mut taken = Some(());
    let read = GitRepo::new(repo, git, None).visit_blobs(&asked, largest, total, &mut |object, content| {
        taken = taken.filter(|()| names_blob(object, content)).and_then(|()| visit(object, content));
    });
    taken.filter(|()| asked.iter().all(|object| read.contains(object)))
}

/// Tell whether this system makes an entry of this mode a link.
fn made_as_a_link(mode: &str) -> bool {
    mode == LINK && cfg!(unix)
}

/// List the index entries that turn what a commit stores into what the folder holds, None when a file could not be read or stored.
pub(super) fn changed_entries(git: &Git, repo: &Path, folder: &Path, stored: &Entries) -> Option<Vec<Vec<u8>>> {
    let mut changed = Vec::new();
    for (path, mode, object) in stored_files(stored) {
        let at = place_in(folder, path)?;
        if fs::symlink_metadata(&at).is_err() {
            changed.push(index_entry("0", &"0".repeat(object.len()), path)?);
            continue;
        }
        let held = Held::read(&at)?;
        let now = held.mode_in_place_of(mode);
        if now != mode || !names_blob(object, &held.bytes) {
            changed.push(index_entry(now, &store_blob(git, repo, held.bytes)?, path)?);
        }
    }
    let key = path_key(git, repo);
    let known: BTreeSet<SurrogateText> = stored.keys().map(&key).collect();
    let mut present = Vec::new();
    names_below(folder, folder, &mut present);
    for path in present.into_iter().filter(|path| !known.contains(&key(path))) {
        let held = Held::read(&place_in(folder, &path)?)?;
        let object = store_blob(git, repo, held.bytes)?;
        changed.push(index_entry(held.mode, &object, &path)?);
    }
    Some(changed)
}

/// Store a file and give the index entry that sets it, None for one equal to what is stored or that could not be stored.
pub(super) fn entry_of(git: &Git, repo: &Path, at: &Path, path: &SurrogateText, stored: Option<&(String, String)>) -> Option<Vec<u8>> {
    let held = Held::read(at)?;
    let mode = stored.map_or("100644", |(mode, _)| held.mode_in_place_of(mode));
    let object = store_blob(git, repo, held.bytes)?;
    (stored != Some(&(mode.to_string(), object.clone()))).then(|| index_entry(mode, &object, path))?
}

/// Write one line of the listing git sets index entries from, None for a path git cannot store.
fn index_entry(mode: &str, object: &str, path: &SurrogateText) -> Option<Vec<u8>> {
    let mut line = format!("{mode} {object}\t").into_bytes();
    line.extend(encoded(path)?);
    Some(line)
}

/// A file or link in the folder: the mode git would store it under, and its content.
struct Held {
    mode: &'static str,
    bytes: Vec<u8>,
}

impl Held {
    fn read(at: &Path) -> Option<Held> {
        let meta = fs::symlink_metadata(at).ok()?;
        if meta.file_type().is_symlink() {
            return Some(Held { mode: LINK, bytes: encoded(&os_text(fs::read_link(at).ok()?.as_os_str()))? });
        }
        Some(Held { mode: if executable(&meta) { "100755" } else { "100644" }, bytes: fs::read(at).ok()? })
    }

    /// The mode to store this under where `stored` was: the stored one, unless a link and a file changed places.
    fn mode_in_place_of<'m>(&self, stored: &'m str) -> &'m str
    where
        'static: 'm,
    {
        if (self.mode == LINK) == made_as_a_link(stored) { stored } else { self.mode }
    }
}

/// Name each file and link under a folder, git's store and the rollback copies left out.
fn names_below(top: &Path, folder: &Path, found: &mut Vec<SurrogateText>) {
    let Ok(listed) = fs::read_dir(folder) else { return };
    for item in listed.flatten() {
        let path = item.path();
        let Some(name) = stored_name(top, &path) else { continue };
        if name.view().is_one_of(&[".git", ROLLBACK_DIR]) {
            continue;
        }
        if item.file_type().is_ok_and(|kind| kind.is_dir()) {
            names_below(top, &path, found);
        } else {
            found.push(name);
        }
    }
}

#[cfg(unix)]
fn executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o100 != 0
}

#[cfg(not(unix))]
fn executable(_meta: &fs::Metadata) -> bool {
    false
}
