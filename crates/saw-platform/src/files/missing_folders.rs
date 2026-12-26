//! Finds what a path opens once every folder it goes in and out of is there.

use std::borrow::Cow;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::links_on_the_way::MOST_LINKS;
use super::stands_in::{names_a_folder, walk_down};

/// Give the place a path leads to with every folder on its way there. The path itself when it can be opened, or leads to nothing then either.
pub fn with_every_folder_there(path: &Path) -> Cow<'_, Path> {
    let is_missing = path.metadata().is_err_and(|error| error.kind() == ErrorKind::NotFound);
    match is_missing.then(|| leads_to(path)).flatten().filter(|place| place != path && place.exists()) {
        Some(place) => Cow::Owned(place),
        None => Cow::Borrowed(path),
    }
}

/// Give a path below the place its folder leads to with every folder on the way there, a link at its last name not followed.
pub fn with_its_folder_there(path: &Path) -> Cow<'_, Path> {
    match path.parent().map(with_every_folder_there).zip(path.file_name()) {
        Some((Cow::Owned(folder), name)) => Cow::Owned(folder.join(name)),
        _ => Cow::Borrowed(path),
    }
}

/// Follow a path over the folders that are not there. None where the system could not go with them there: through a file, or in a loop of links.
fn leads_to(path: &Path) -> Option<PathBuf> {
    let (mut left, mut links, mut ends_in_a_folder) = (Vec::new(), 0, names_a_folder(path));
    let mut at = walk_down(&std::path::absolute(path).ok()?, &mut left)?;
    while let Some(part) = left.pop() {
        if part == ".." {
            if at.symlink_metadata().is_ok_and(|found| !found.is_dir()) {
                return None;
            }
            at.pop();
            continue;
        }
        at.push(part);
        let Ok(target) = fs::read_link(&at) else { continue };
        links += 1;
        if links > MOST_LINKS {
            return None;
        }
        ends_in_a_folder |= left.is_empty() && names_a_folder(&target);
        at.pop();
        at = walk_down(&target, &mut left).unwrap_or(at);
    }
    (!ends_in_a_folder || at.is_dir()).then_some(at)
}
