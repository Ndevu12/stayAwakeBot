//! A removal on one volume deletes a link itself and everything else under the entry on that volume,
//! at any depth, and refuses, keeping the folders above, any folder on another volume, any folder
//! that changed between its look and its opening, and anything the system would not open, list or
//! delete. The system calls are a tree in memory, as Windows answers them.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::write::one_volume::{EntryFacts, VolumeEntries, remove_on_one_volume};

const VOLUME: u64 = 7;

/// A tree of entries by path, with the failures a test asks for.
#[derive(Default)]
struct Tree {
    entries: RefCell<BTreeMap<PathBuf, EntryFacts>>,
    children: RefCell<BTreeMap<PathBuf, BTreeSet<OsString>>>,
    next_index: RefCell<u64>,
    refuse_hold: BTreeSet<PathBuf>,
    refuse_names: BTreeSet<PathBuf>,
    refuse_delete: BTreeSet<PathBuf>,
    swapped_when_held: BTreeSet<PathBuf>,
    unreadable: BTreeSet<PathBuf>,
}

impl Tree {
    fn add(&self, path: &str, is_folder: bool, is_link: bool, volume: u64) {
        let mut index = self.next_index.borrow_mut();
        *index += 1;
        let path = PathBuf::from(path);
        let parent = path.parent().expect("a parent").to_path_buf();
        self.children.borrow_mut().entry(parent).or_default().insert(path.file_name().expect("a name").to_os_string());
        self.entries.borrow_mut().insert(path, EntryFacts { volume, index: *index, is_link, is_folder });
    }

    fn take_away(&self, path: &Path) -> bool {
        let parent = path.parent().expect("a parent");
        self.children.borrow_mut().get_mut(parent).map(|names| names.remove(path.file_name().expect("a name")));
        self.entries.borrow_mut().remove(path).is_some()
    }

    fn folder(&self, path: &str) {
        self.add(path, true, false, VOLUME);
    }

    fn file(&self, path: &str) {
        self.add(path, false, false, VOLUME);
    }

    fn left(&self) -> Vec<String> {
        self.entries.borrow().keys().map(|path| path.display().to_string()).collect()
    }
}

impl VolumeEntries for Tree {
    type Held = PathBuf;

    fn look_at(&self, path: &Path) -> io::Result<EntryFacts> {
        if self.unreadable.contains(path) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        self.entries.borrow().get(path).copied().ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }

    fn hold_folder(&self, path: &Path) -> io::Result<(PathBuf, EntryFacts)> {
        if self.refuse_hold.contains(path) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let mut found = self.look_at(path)?;
        if self.swapped_when_held.contains(path) {
            found.index += 1000;
        }
        Ok((path.to_path_buf(), found))
    }

    fn names(&self, folder: &PathBuf) -> io::Result<Vec<OsString>> {
        if self.refuse_names.contains(folder) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        Ok(self.children.borrow().get(folder).map(|names| names.iter().cloned().collect()).unwrap_or_default())
    }

    fn delete_held(&self, folder: &PathBuf, path: &Path) -> io::Result<()> {
        assert_eq!(folder, path, "a folder is deleted through its own handle");
        if self.refuse_delete.contains(path) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        assert!(self.children.borrow().get(path).is_none_or(BTreeSet::is_empty), "{} is deleted only once empty", path.display());
        self.take_away(path);
        Ok(())
    }

    fn delete_entry(&self, path: &Path) -> bool {
        !self.refuse_delete.contains(path) && self.take_away(path)
    }
}

fn kit(tree: &Tree) {
    tree.folder("kit");
    tree.folder("kit/deep");
    tree.folder("kit/deep/inner");
    tree.file("kit/deep/inner/file");
    tree.file("kit/loose");
    tree.add("kit/read-only", false, false, VOLUME);
}

#[test]
fn everything_under_the_entry_is_removed() {
    let tree = Tree::default();
    kit(&tree);
    tree.folder("outside");
    assert!(remove_on_one_volume(&tree, Path::new("kit"), VOLUME));
    assert_eq!(tree.left(), ["outside"]);
}

#[test]
fn a_missing_entry_is_already_gone_and_one_that_cannot_be_looked_at_is_refused() {
    let tree = Tree { unreadable: BTreeSet::from([PathBuf::from("hidden")]), ..Tree::default() };
    assert!(remove_on_one_volume(&tree, Path::new("missing"), VOLUME));
    assert!(!remove_on_one_volume(&tree, Path::new("hidden"), VOLUME));
}

#[test]
fn a_link_or_junction_inside_is_deleted_itself_and_what_it_points_to_is_untouched() {
    let tree = Tree::default();
    kit(&tree);
    tree.folder("outside");
    tree.file("outside/kept");
    tree.add("kit/deep/to-outside", true, true, VOLUME);
    tree.add("kit/to-another-volume", true, true, VOLUME + 1);
    assert!(remove_on_one_volume(&tree, Path::new("kit"), VOLUME));
    assert_eq!(tree.left(), ["outside", "outside/kept"]);
}

#[test]
fn a_folder_on_another_volume_is_refused_and_the_folders_above_it_are_kept() {
    let tree = Tree::default();
    kit(&tree);
    tree.add("kit/deep/mounted", true, false, VOLUME + 1);
    tree.add("kit/deep/mounted/kept", false, false, VOLUME + 1);
    assert!(!remove_on_one_volume(&tree, Path::new("kit"), VOLUME));
    assert_eq!(tree.left(), ["kit", "kit/deep", "kit/deep/mounted", "kit/deep/mounted/kept"]);
}

#[test]
fn an_entry_that_is_itself_on_another_volume_is_refused() {
    let tree = Tree::default();
    tree.add("kit", true, false, VOLUME + 1);
    assert!(!remove_on_one_volume(&tree, Path::new("kit"), VOLUME));
    assert_eq!(tree.left(), ["kit"]);
}

#[test]
fn a_folder_swapped_between_its_look_and_its_opening_is_refused() {
    let tree = Tree { swapped_when_held: BTreeSet::from([PathBuf::from("kit/deep/inner")]), ..Tree::default() };
    kit(&tree);
    assert!(!remove_on_one_volume(&tree, Path::new("kit"), VOLUME));
    assert_eq!(tree.left(), ["kit", "kit/deep", "kit/deep/inner", "kit/deep/inner/file"]);
}

#[test]
fn a_folder_that_cannot_be_held_listed_or_deleted_is_refused_and_its_siblings_still_go() {
    for refusal in ["hold", "names", "delete"] {
        let mut tree = Tree::default();
        let inner = BTreeSet::from([PathBuf::from("kit/deep/inner")]);
        match refusal {
            "hold" => tree.refuse_hold = inner,
            "names" => tree.refuse_names = inner,
            _ => tree.refuse_delete = inner,
        }
        kit(&tree);
        tree.file("kit/deep/sibling");
        assert!(!remove_on_one_volume(&tree, Path::new("kit"), VOLUME), "{refusal}");
        let kept = if refusal == "delete" { vec!["kit", "kit/deep", "kit/deep/inner"] } else { vec!["kit", "kit/deep", "kit/deep/inner", "kit/deep/inner/file"] };
        assert_eq!(tree.left(), kept, "{refusal}");
    }
}

#[test]
fn a_file_that_cannot_be_deleted_keeps_every_folder_above_it() {
    let tree = Tree { refuse_delete: BTreeSet::from([PathBuf::from("kit/deep/inner/file")]), ..Tree::default() };
    kit(&tree);
    assert!(!remove_on_one_volume(&tree, Path::new("kit"), VOLUME));
    assert_eq!(tree.left(), ["kit", "kit/deep", "kit/deep/inner", "kit/deep/inner/file"]);
}

#[test]
fn a_file_at_the_name_is_deleted_itself() {
    let tree = Tree::default();
    tree.file("loose");
    assert!(remove_on_one_volume(&tree, Path::new("loose"), VOLUME));
    assert!(tree.left().is_empty());
}

#[test]
fn five_thousand_levels_are_removed_with_no_depth_limit() {
    let tree = Tree::default();
    let mut path = String::from("kit");
    tree.folder(&path);
    for _ in 0..5000 {
        path.push_str("/d");
        tree.folder(&path);
    }
    tree.file(&format!("{path}/leaf"));
    assert!(remove_on_one_volume(&tree, Path::new("kit"), VOLUME));
    assert!(tree.left().is_empty());
}
