//! Writes the entries a commit stores into a fix's folder, and lists the index entries that differ from them now.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use saw_git::Git;
use saw_git::governed::written::windows_can_hold;
use saw_git::history::GitRepo;
use saw_git::history::reads::ObjectReads;
use saw_git::working_tree::listed_entries::{Entries, path_key};
use saw_git::working_tree::saved_branch::store_blob;
use saw_platform::files::path_of_text;
use saw_platform::os_text::os_text;
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::remediation::changes::ROLLBACK_DIR;

/// The mode a link is stored under.
pub(super) const LINK: &str = "120000";
/// The mode a submodule is stored under.
pub(super) const SUBMODULE: &str = "160000";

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

/// The files a commit stores below each blob's id: the path and mode of each, submodules left out.
fn files_by_blob(stored: &Entries) -> BTreeMap<&str, Vec<(&SurrogateText, &str)>> {
    let mut files: BTreeMap<&str, Vec<(&SurrogateText, &str)>> = BTreeMap::new();
    for (path, listed) in stored {
        if let Some((mode, object)) = listed.first().filter(|(mode, _)| mode != SUBMODULE) {
            files.entry(object).or_default().push((path, mode));
        }
    }
    files
}

/// Hand each file a commit stores to a visitor with its mode and content, from one git process. Gives the ids of the blobs read.
fn visit_files<'e>(git: &Git, repo: &Path, stored: &'e Entries, visit: &mut dyn FnMut(&'e SurrogateText, &'e str, &[u8])) -> BTreeSet<String> {
    let files = files_by_blob(stored);
    let blobs: Vec<String> = files.keys().map(|blob| blob.to_string()).collect();
    GitRepo::new(repo, git, None).visit_blobs(&blobs, u64::MAX, u64::MAX, &mut |blob, content| {
        for (path, mode) in files.get(blob).into_iter().flatten() {
            visit(path, mode, content);
        }
    })
}

/// Write every file a commit stores into a folder, None when one could not be read, written or held in its place.
pub(super) fn write_files(git: &Git, repo: &Path, folder: &Path, stored: &Entries) -> Option<()> {
    let files = files_by_blob(stored);
    for (path, _) in files.values().flatten() {
        if !stays_in_a_checkout(path) {
            return None;
        }
        fs::create_dir_all(place_in(folder, path)?.parent()?).ok()?;
    }
    let mut every_one_written = true;
    let read = visit_files(git, repo, stored, &mut |path, mode, content| {
        every_one_written &= place_in(folder, path).is_some_and(|at| write_entry(&at, content, mode).is_ok());
    });
    (every_one_written && read.len() == files.len()).then_some(())
}

/// Name the files whose mode and content in the folder are the stored ones.
fn unchanged_files<'e>(git: &Git, repo: &Path, folder: &Path, stored: &'e Entries) -> BTreeSet<&'e SurrogateText> {
    let mut unchanged = BTreeSet::new();
    visit_files(git, repo, stored, &mut |path, mode, content| {
        let held = place_in(folder, path).and_then(|at| Held::read(&at));
        if held.is_some_and(|held| held.mode_in_place_of(mode) == mode && held.bytes == content) {
            unchanged.insert(path);
        }
    });
    unchanged
}

/// List the index entries that turn what a commit stores into what the folder holds, None when a file could not be read or stored.
pub(super) fn changed_entries(git: &Git, repo: &Path, folder: &Path, stored: &Entries) -> Option<Vec<Vec<u8>>> {
    let mut changed = Vec::new();
    let unchanged = unchanged_files(git, repo, folder, stored);
    for (path, listed) in stored.iter().filter(|(path, _)| !unchanged.contains(path)) {
        let Some((mode, object)) = listed.first().filter(|(mode, _)| mode != SUBMODULE) else { continue };
        let at = place_in(folder, path)?;
        if fs::symlink_metadata(&at).is_err() {
            changed.push(index_entry("0", &"0".repeat(object.len()), path)?);
            continue;
        }
        let held = Held::read(&at)?;
        let (now, holds) = (held.mode_in_place_of(mode), store_blob(git, repo, held.bytes)?);
        if now != mode || holds != *object {
            changed.push(index_entry(now, &holds, path)?);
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
        let was_a_link = stored == LINK && cfg!(unix);
        if (self.mode == LINK) == was_a_link { stored } else { self.mode }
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
