//! Writes the entries a commit stores into a fix's folders.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use saw_git::Git;
use saw_git::governed::written::windows_can_hold;
use saw_git::history::GitRepo;
use saw_git::history::object_hash::names_blob;
use saw_git::history::reads::ObjectReads;
use saw_git::working_tree::listed_entries::{Entries, blob};
use saw_platform::files::path_of_text;
use saw_platform::os_text::os_text;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::fix_folders::{FixFolders, Placing};

/// The mode a link is stored under.
pub(super) const LINK: &str = "120000";
/// The mode a submodule is stored under.
pub(super) const SUBMODULE: &str = "160000";
/// The longest link target read with every other one, and the most bytes they may take together.
const LONGEST_LINK_BYTES: u64 = 1 << 12;
const MOST_LINK_BYTES: u64 = 1 << 24;
/// What the mode of every regular file starts with.
pub(super) const REGULAR_FILE: &str = "100";

/// Tell whether a stored path stays below a checkout and outside its git folder, under a name the system can hold.
pub(super) fn stays_in_a_checkout(path: &SurrogateText) -> bool {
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
pub(super) fn stored_files(stored: &Entries) -> impl Iterator<Item = (&SurrogateText, &str, &str)> {
    stored.iter().filter_map(|(path, listed)| listed.first().filter(|(mode, _)| mode != SUBMODULE).map(|(mode, object)| (path, mode.as_str(), object.as_str())))
}

/// Write the files a commit stores into new folders, or the `wanted` ones among all its folders: all at once, or one by one when that does not give every file exactly. None when one could not be read or written.
pub(super) fn folders_of_stored_files(git: &Git, scratch: &Scratch, repo: &Path, stored: &Entries, wanted: Option<&Entries>) -> Option<FixFolders> {
    if !stored_files(stored).all(|(path, ..)| stays_in_a_checkout(path)) {
        return None;
    }
    [write_all_at_once, write_one_by_one].into_iter().find_map(|write| {
        let mut placing = Placing::new(scratch, repo);
        let ready = wanted.is_none() || placing.make_folders_of(stored_files(stored).map(|(path, ..)| path)).is_some();
        match ready.then(|| write(git, repo, &mut placing, wanted.unwrap_or(stored))).flatten() {
            Some(()) if !placing.held_apart().any(|path| stores_a_folder_above_as_a_file(stored, path)) => placing.done(),
            _ => {
                placing.release();
                None
            }
        }
    })
}

/// Tell whether a commit made to mislead stores a file under the exact name of a folder above this one.
fn stores_a_folder_above_as_a_file(stored: &Entries, path: &SurrogateText) -> bool {
    folders_above(path).any(|folder| stored.contains_key(&folder))
}

fn folders_above(path: &SurrogateText) -> impl Iterator<Item = SurrogateText> + '_ {
    std::iter::successors(path.view().rsplit_once('/'), |(above, _)| above.rsplit_once('/')).map(|(folder, _)| folder.to_text())
}

/// Tell whether a file at this path would take the place of something else a commit stores: a folder, a link, a submodule, or a file where one of its folders goes.
pub(super) fn takes_the_place_of_another(stored: &Entries, path: &SurrogateText) -> bool {
    let is_no_file = |listed: &Vec<(String, String)>| listed.iter().any(|(mode, _)| !mode.starts_with(REGULAR_FILE));
    let is_a_folder = || stored.keys().any(|other| folders_above(other).any(|folder| folder == *path));
    stores_a_folder_above_as_a_file(stored, path) || stored.get(path).is_some_and(is_no_file) || is_a_folder()
}

/// Write each stored file in path order, with one git process each.
fn write_one_by_one(git: &Git, repo: &Path, placing: &mut Placing<'_>, stored: &Entries) -> Option<()> {
    stored_files(stored).try_for_each(|(path, mode, object)| {
        let bytes = blob(git, repo, object)?;
        placing.place(path, &|at| write_entry(at, &bytes, mode)).map(|_| ())
    })
}

/// Write every stored file with one git process for the links and one for the rest. None when a blob does not come as its id names it.
fn write_all_at_once(git: &Git, repo: &Path, placing: &mut Placing<'_>, stored: &Entries) -> Option<()> {
    let (mut targets, mut files): (BTreeMap<&str, Vec<u8>>, BTreeMap<&str, Vec<(PathBuf, &str)>>) = Default::default();
    let links = stored_files(stored).filter(|(_, mode, _)| made_as_a_link(mode)).map(|(.., object)| object).collect();
    read_each(git, repo, &links, (LONGEST_LINK_BYTES, MOST_LINK_BYTES), &mut |object, target| targets.insert(*links.get(object)?, target.to_vec()).map_or(Some(()), |_| None))?;
    for (path, mode, object) in stored_files(stored) {
        if made_as_a_link(mode) {
            let target = targets.get(object)?;
            placing.place(path, &|at| write_entry(at, target, mode))?;
        } else {
            let at = placing.place(path, &|at| fs::File::create_new(at).map(drop))?;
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
pub(super) fn made_as_a_link(mode: &str) -> bool {
    mode == LINK && cfg!(unix)
}
