//! Tells how a disk spells the paths below a folder, where one place answers to several names.

use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use saw_utils::git_paths::composed_path;

/// How a disk spells the paths below one folder, each folder listed once.
#[derive(Debug)]
pub struct SpelledOnDisk {
    root: PathBuf,
    listed: RefCell<HashMap<PathBuf, Rc<Listing>>>,
}

/// What one folder lists, a link listing nothing of where it leads.
#[derive(Debug, Default)]
struct Listing {
    folder: PathBuf,
    is_link: bool,
    names: HashSet<OsString>,
    by_entry: OnceCell<HashMap<Entry, Vec<OsString>>>,
}

impl SpelledOnDisk {
    /// Answer for the paths below a folder.
    pub fn below(root: &Path) -> SpelledOnDisk {
        SpelledOnDisk { root: root.to_path_buf(), listed: RefCell::default() }
    }

    /// Spell a path relative to the folder in the names the disk lists, down to the last part it has or the first link.
    /// A part no listing accounts for keeps the name it was asked by.
    pub fn spelled(&self, relative: &Path) -> PathBuf {
        let mut spelled = PathBuf::new();
        for part in relative.components() {
            let Component::Normal(name) = part else { continue };
            let listing = self.listing_of(&spelled);
            if listing.is_link {
                break;
            }
            if listing.names.contains(name) {
                spelled.push(name);
                continue;
            }
            let Some(entry) = entry_at(&listing.folder.join(name)) else { break };
            spelled.push(listing.name_of(&entry, name).unwrap_or(name));
        }
        spelled
    }

    fn listing_of(&self, relative: &Path) -> Rc<Listing> {
        let read = || Rc::new(Listing::of(self.root.join(relative), relative.as_os_str().is_empty()));
        Rc::clone(self.listed.borrow_mut().entry(relative.to_path_buf()).or_insert_with(read))
    }
}

impl Listing {
    fn of(folder: PathBuf, is_root: bool) -> Listing {
        if !is_root && fs::symlink_metadata(&folder).is_ok_and(|found| found.file_type().is_symlink()) {
            return Listing { folder, is_link: true, ..Listing::default() };
        }
        let names = fs::read_dir(&folder).map(|entries| entries.flatten().map(|entry| entry.file_name()).collect()).unwrap_or_default();
        Listing { folder, names, ..Listing::default() }
    }

    /// Find the listed name of an entry reached by another name, one that differs in letter case or Unicode form alone before any other.
    fn name_of(&self, entry: &Entry, asked: &OsStr) -> Option<&OsStr> {
        let by_entry = self.by_entry.get_or_init(|| {
            let mut found: HashMap<Entry, Vec<OsString>> = HashMap::new();
            self.names.iter().filter_map(|name| Some((entry_at(&self.folder.join(name))?, name))).for_each(|(entry, name)| found.entry(entry).or_default().push(name.clone()));
            found.values_mut().for_each(|names| names.sort());
            found
        });
        let folded = |name: &OsStr| name.to_str().map(|text| composed_path(text, true));
        let (names, wanted) = (by_entry.get(entry)?, folded(asked));
        names.iter().find(|name| wanted.is_some() && folded(name) == wanted).or(names.first()).map(OsString::as_os_str)
    }
}

/// Tell whether a disk finds what lies at a place under its name in other letters too.
pub fn answers_in_other_letters(place: &Path) -> bool {
    let swapped = |letter: char| if letter.is_ascii_lowercase() { letter.to_ascii_uppercase() } else { letter.to_ascii_lowercase() };
    let other = place.file_name().and_then(OsStr::to_str).map(|name| name.chars().map(swapped).collect::<String>());
    let Some(other) = other.filter(|other| place.file_name() != Some(OsStr::new(other))) else { return false };
    entry_at(place).is_some_and(|entry| entry_at(&place.with_file_name(other)) == Some(entry))
}

/// What tells one entry of a folder from another: the file it names, a link being itself and not where it leads.
#[cfg(unix)]
type Entry = (u64, u64);
#[cfg(not(unix))]
type Entry = PathBuf;

#[cfg(unix)]
fn entry_at(path: &Path) -> Option<Entry> {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).ok().map(|found| (found.dev(), found.ino()))
}

#[cfg(not(unix))]
fn entry_at(path: &Path) -> Option<Entry> {
    fs::symlink_metadata(path).ok()?;
    Some(fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()))
}
