//! Finds the files git tracks that a folder's disk does not show under their own name, and those that share their place with one.

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use saw_detect::matchers::FilePath;
use saw_platform::files::{SpelledOnDisk, path_of_bytes};
use saw_utils::git_paths::composed_path;

use super::Folder;
use super::names::exact_name;

/// The files git tracks and a reading covers that the disk shows under another name, and those another tracked file shares its place with.
#[derive(Debug, Clone, Default)]
pub struct Misnamed {
    /// The files whose place another tracked file has, as on a disk that ignores letter case one of `README.md` and `readme.md` does, each with what the disk lists there.
    pub hidden: Vec<(FilePath, FilePath)>,
    /// The files the disk lists in the place of another tracked one, whose text on disk may be the other's.
    pub shared: Vec<FilePath>,
    /// The files the disk holds under another spelling, each with the name the disk lists.
    pub respelled: Vec<(FilePath, FilePath)>,
}

/// A path's text with its letter case and Unicode form folded.
fn folded(path: &Path) -> PathBuf {
    PathBuf::from(composed_path(&path.to_string_lossy(), true))
}

impl Folder {
    /// List each file git tracks and this reading covers that the disk shows under another name, or that shares its place with one.
    pub fn misnamed(&self) -> Misnamed {
        let names = self.coverage.tracked_names();
        if names.is_empty() {
            return Misnamed::default();
        }
        let listed: HashSet<FilePath> = self.files().into_iter().collect();
        let tracked: HashSet<PathBuf> = names.iter().filter_map(|name| path_of_bytes(name)).collect();
        let name = |path: &Path| FilePath::new(exact_name(path));
        let covers = |path: &Path| if self.narrowed.is_some() { listed.contains(&name(path)) } else { self.is_under_the_start(path) && self.coverage.reads_tracked(path) };
        let disk = SpelledOnDisk::below(&self.root);
        let asked = self.names_to_look_up(&tracked, &listed);
        let mut found: Vec<(&PathBuf, PathBuf)> = asked.into_iter().map(|path| (path, disk.spelled(path))).filter(|(path, spelled)| !path.starts_with(spelled)).collect();
        if found.is_empty() {
            return Misnamed::default();
        }
        found.sort();
        let mut sharing: HashMap<&PathBuf, usize> = HashMap::new();
        found.iter().for_each(|(_, spelled)| *sharing.entry(spelled).or_default() += 1);
        let folders: HashSet<&Path> = tracked.iter().flat_map(|file| file.ancestors().skip(1)).collect();
        let mut misnamed = Misnamed::default();
        for (path, spelled) in &found {
            let whole = path.components().count() == spelled.components().count();
            let taken = spelled.ancestors().any(|place| !path.starts_with(place) && tracked.contains(place)) || whole && (sharing[spelled] > 1 || folders.contains(spelled.as_path()));
            if taken && covers(path) {
                misnamed.hidden.push((name(path), name(spelled)));
            }
            if whole && tracked.contains(spelled) && covers(spelled) {
                misnamed.shared.push(name(spelled));
            }
            if whole && !taken && self.narrowed.is_none() && covers(path) && !differ_only_in_form(path, spelled) {
                misnamed.respelled.push((name(path), name(spelled)));
            }
        }
        misnamed.shared.dedup();
        misnamed
    }

    /// Choose the tracked names whose place on disk has to be looked up: for a whole reading each one under its start in any spelling that
    /// is not listed as it is, for a narrowed one each that is, or in any spelling lies at, above or below, a file it reads.
    fn names_to_look_up<'t>(&self, tracked: &'t HashSet<PathBuf>, listed: &HashSet<FilePath>) -> Vec<&'t PathBuf> {
        let Some(narrowed) = &self.narrowed else {
            let start = self.within.as_deref().map(|within| folded(&plain_parts(within)));
            let below_the_start = |path: &Path| start.as_ref().is_none_or(|start| folded(path).starts_with(start));
            return tracked.iter().filter(|path| !listed.contains(&FilePath::new(exact_name(path))) && below_the_start(path)).collect();
        };
        let read: HashSet<PathBuf> = narrowed.listed.iter().filter_map(|name| self.path_of(name)).filter_map(|path| path.strip_prefix(&self.root).ok().map(folded)).collect();
        let above: HashSet<&Path> = read.iter().flat_map(|path| path.ancestors()).collect();
        tracked.iter().filter(|path| { let path = folded(path); above.contains(path.as_path()) || path.ancestors().any(|place| read.contains(place)) }).collect()
    }

    fn is_under_the_start(&self, path: &Path) -> bool {
        self.within.as_ref().is_none_or(|within| path.starts_with(plain_parts(within)))
    }
}

fn plain_parts(path: &Path) -> PathBuf {
    path.components().filter(|part| *part != Component::CurDir).collect()
}

/// Tell whether two paths are one text written in two Unicode forms.
fn differ_only_in_form(one: &Path, other: &Path) -> bool {
    let form = |path: &Path| path.to_str().map(|text| composed_path(text, false));
    form(one).is_some() && form(one) == form(other)
}
