//! Finds the files git tracks that a folder's disk does not show under their own name, and those that share their place with one.

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use saw_detect::matchers::FilePath;
use saw_platform::files::{SpelledOnDisk, answers_in_other_letters};
use saw_utils::characters::is_default_ignorable;
use saw_utils::git_paths::composed_path;

use super::Folder;
use super::names::{exact_name, path_of_name};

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

/// A path's text with its letter case and Unicode form folded, and the characters some disks ignore in a name left out.
fn folded(path: &Path) -> PathBuf {
    let text: String = path.to_string_lossy().chars().filter(|character| !is_default_ignorable(*character)).collect();
    PathBuf::from(composed_path(&text, true))
}

impl Folder {
    /// List each file git tracks and this reading covers that the disk shows under another name, or that shares its place with one. A
    /// reading of one named file covers every file with the place of that name on disk.
    pub fn misnamed(&self, tracked: &HashSet<PathBuf>, names_one_file: bool) -> Misnamed {
        if tracked.is_empty() {
            return Misnamed::default();
        }
        let listed: HashSet<FilePath> = self.files().into_iter().collect();
        let name = |path: &Path| FilePath::new(exact_name(path));
        let disk = SpelledOnDisk::below(&self.root);
        let start = self.within.as_deref().map(|within| disk.spelled(&plain_parts(within)));
        let depth = start.as_ref().map_or(0, |start| start.components().count());
        let named: Vec<PathBuf> = if names_one_file { listed.iter().filter_map(|name| path_of_name(name.exact())).map(|path| disk.spelled(&path)).collect() } else { Vec::new() };
        let covers = |path: &Path, spelled: &Path| match &self.narrowed {
            Some(_) if names_one_file => named.iter().any(|place| spelled.starts_with(place)),
            Some(_) => listed.contains(&name(path)),
            None => self.also_read.contains(path) || start.as_ref().is_none_or(|start| spelled.starts_with(start)) && [path, spelled].iter().any(|name| self.coverage.reads_below(depth, name)),
        };
        let asked = self.names_to_look_up(tracked, &listed);
        let mut found: Vec<(&PathBuf, PathBuf)> = asked.into_iter().map(|path| (path, disk.spelled(path))).filter(|(path, spelled)| *path != spelled).collect();
        if found.is_empty() {
            return Misnamed::default();
        }
        found.sort();
        let whole = |path: &Path, spelled: &Path| path.components().count() == spelled.components().count();
        let mut sharing: HashMap<&PathBuf, usize> = HashMap::new();
        found.iter().for_each(|(_, spelled)| *sharing.entry(spelled).or_default() += 1);
        let files: HashSet<&Path> = found.iter().filter(|(path, spelled)| whole(path, spelled)).map(|(_, spelled)| spelled.as_path()).collect();
        let folders: HashSet<&Path> = tracked.iter().chain(found.iter().map(|(_, spelled)| spelled)).flat_map(|file| file.ancestors().skip(1)).collect();
        let mut misnamed = Misnamed::default();
        for (path, spelled) in &found {
            let whole = whole(path, spelled);
            let shares = if whole { sharing[spelled] > 1 || folders.contains(spelled.as_path()) } else { files.contains(spelled.as_path()) };
            let taken = shares || spelled.ancestors().any(|place| !path.starts_with(place) && tracked.contains(place));
            if taken && covers(path, spelled) {
                misnamed.hidden.push((name(path), name(spelled)));
            }
            if whole && tracked.contains(spelled) && covers(spelled, spelled) {
                misnamed.shared.push(name(spelled));
            }
            if whole && !taken && (self.narrowed.is_none() || names_one_file) && covers(path, spelled) && !differ_only_in_form(path, spelled) {
                misnamed.respelled.push((name(path), name(spelled)));
            }
        }
        misnamed.shared.dedup();
        misnamed
    }

    /// Choose the tracked names whose place on disk has to be looked up: those the listing lacks. A narrowed reading takes those that share
    /// a path with a file it reads, in any spelling.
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

    /// Tell whether the disk may take two names git tracks here for one.
    pub fn may_take_two_names_for_one(&self) -> bool {
        let first = self.names().listed.first().and_then(|name| self.path_of(name));
        [Some(self.root.join(".git")), Some(self.scan_root()), first].iter().flatten().any(|place| answers_in_other_letters(place))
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
