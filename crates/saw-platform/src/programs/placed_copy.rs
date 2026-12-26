//! Places a copy of a program under another name, and the mark beside it that turns saw's check on
//! for every run of the copy.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::files::presence::anything_at;
use crate::sandbox::write::{AtALink, Mode, make_folder, remove_file, rename_beside, replace};

const TURNED_ON_MARK: &str = "checks-git-in-terminals";
const TURNED_ON_TEXT: &[u8] = b"Written by `saw govern install`. Remove it with `saw govern uninstall`.\n";
/// What a copy still running is renamed to when a new one takes its place.
const SET_ASIDE_ENDING: &str = ".old";

/// Tell whether two files hold the same bytes.
pub fn same_contents(one: &Path, other: &Path) -> bool {
    let size = |path: &Path| fs::metadata(path).ok().filter(fs::Metadata::is_file).map(|found| found.len());
    size(one).is_some() && size(one) == size(other) && matches!((fs::read(one), fs::read(other)), (Ok(one), Ok(other)) if one == other)
}

/// Put a copy of a program at a path, over an older copy even while that one runs.
pub fn place_copy(program: &Path, copy: &Path) -> io::Result<()> {
    if !same_contents(program, copy) {
        let bytes = fs::read(program)?;
        if put(copy, &bytes).is_err() {
            replace_a_running(copy, &bytes)?;
        }
    }
    let _ = fs::remove_file(set_aside(copy));
    Ok(())
}

/// What removing a copy found and what it could not remove.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Removal {
    pub there_was_one: bool,
    pub left: Vec<PathBuf>,
}

/// Remove a copy and what is left of an older one.
pub fn remove_copy(copy: &Path) -> Removal {
    let mut removal = Removal::default();
    for file in [copy.to_path_buf(), set_aside(copy)] {
        removal.there_was_one |= anything_at(&file);
        if removed(&file).is_err() {
            removal.left.push(file);
        }
    }
    removal
}

/// Turn saw's check on for the copies in a folder.
pub fn turn_on_in(folder: &Path) -> io::Result<()> {
    make_folder(folder, None)?;
    Ok(replace(&folder.join(TURNED_ON_MARK), TURNED_ON_TEXT, Mode::AsAPlainWrite, AtALink::Replace)?)
}

/// Turn saw's check off for the copies in a folder.
pub fn turn_off_in(folder: &Path) -> io::Result<()> {
    removed(&folder.join(TURNED_ON_MARK))
}

/// Tell whether saw's check is turned on for the copies in a folder.
pub fn turned_on_in(folder: &Path) -> bool {
    folder.join(TURNED_ON_MARK).is_file()
}

/// Tell whether the running program is a copy saw's check is turned on for.
pub fn this_copy_is_turned_on() -> bool {
    env::current_exe().is_ok_and(|program| program.parent().is_some_and(turned_on_in))
}

/// Give a PATH without the folders whose copies saw's check is turned on for.
pub fn path_without_turned_on_folders(path: &OsStr) -> OsString {
    if !env::split_paths(path).any(|folder| turned_on_in(&folder)) {
        return path.to_os_string();
    }
    env::join_paths(env::split_paths(path).filter(|folder| !turned_on_in(folder))).unwrap_or_default()
}

fn put(copy: &Path, bytes: &[u8]) -> io::Result<()> {
    Ok(replace(copy, bytes, Mode::Set(0o755), AtALink::Replace)?)
}

/// Rename a copy that cannot be written over, and put the new one at its name or the old one back.
fn replace_a_running(copy: &Path, bytes: &[u8]) -> io::Result<()> {
    let (Some(folder), Some(name)) = (copy.parent(), copy.file_name()) else { return Err(io::ErrorKind::InvalidInput.into()) };
    let aside = set_aside(copy);
    removed(&aside)?;
    let aside_name = aside.file_name().unwrap_or_default();
    rename_beside(folder, name, aside_name)?;
    put(copy, bytes).inspect_err(|_| {
        let _ = rename_beside(folder, aside_name, name);
    })
}

fn set_aside(copy: &Path) -> PathBuf {
    let mut name = copy.as_os_str().to_os_string();
    name.push(SET_ASIDE_ENDING);
    name.into()
}

fn removed(path: &Path) -> io::Result<()> {
    match remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}
