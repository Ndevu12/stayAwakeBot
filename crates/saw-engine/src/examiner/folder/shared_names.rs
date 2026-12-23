//! Finds the files git tracks that a folder's disk does not show under their own name.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use saw_detect::matchers::FilePath;
use saw_platform::files::{SpelledOnDisk, path_of_bytes};
use saw_utils::git_paths::composed_path;

use super::Folder;
use super::names::exact_name;

/// The files git tracks that the disk shows under another name.
#[derive(Debug, Clone, Default)]
pub struct Misnamed {
    /// The files whose place another tracked file has, as on a disk that ignores letter case one of `README.md` and `readme.md` does, each with what the disk lists there.
    pub hidden: Vec<(FilePath, FilePath)>,
    /// The files the disk holds under another spelling, each with the name the disk lists.
    pub respelled: Vec<(FilePath, FilePath)>,
}

impl Folder {
    /// List each file git tracks and this reading covers that the disk shows under another name.
    pub fn misnamed(&self) -> Misnamed {
        let names = self.coverage.tracked_names();
        if names.is_empty() {
            return Misnamed::default();
        }
        let listed: HashSet<FilePath> = self.files().into_iter().collect();
        let tracked: HashSet<PathBuf> = names.iter().filter_map(|name| path_of_bytes(name)).collect();
        let disk = SpelledOnDisk::below(&self.root);
        let asked = |path: &&PathBuf| self.is_under_the_start(path) && listed.contains(&FilePath::new(exact_name(path))) == self.narrowed.is_some();
        let mut found: Vec<(&PathBuf, PathBuf)> = tracked.iter().filter(asked).map(|path| (path, disk.spelled(path))).filter(|(path, spelled)| !path.starts_with(spelled) && self.coverage.reads_tracked(path)).collect();
        found.sort();
        let mut sharing: HashMap<&PathBuf, usize> = HashMap::new();
        found.iter().for_each(|(_, spelled)| *sharing.entry(spelled).or_default() += 1);
        let folders = OnceCell::new();
        let is_tracked_folder = |path: &Path| folders.get_or_init(|| tracked.iter().flat_map(|file| file.ancestors().skip(1)).collect::<HashSet<&Path>>()).contains(path);
        let mut misnamed = Misnamed::default();
        for (path, spelled) in &found {
            let whole = path.components().count() == spelled.components().count();
            let taken = spelled.ancestors().any(|place| !path.starts_with(place) && tracked.contains(place)) || whole && (sharing[spelled] > 1 || is_tracked_folder(spelled));
            let name = |path: &Path| FilePath::new(exact_name(path));
            if taken {
                misnamed.hidden.push((name(path), name(spelled)));
            } else if whole && self.narrowed.is_none() && !differ_only_in_form(path, spelled) {
                misnamed.respelled.push((name(path), name(spelled)));
            }
        }
        misnamed
    }

    fn is_under_the_start(&self, path: &Path) -> bool {
        self.within.as_ref().is_none_or(|within| path.starts_with(within.components().filter(|part| *part != Component::CurDir).collect::<PathBuf>()))
    }
}

/// Tell whether two paths are one text written in two Unicode forms.
fn differ_only_in_form(one: &Path, other: &Path) -> bool {
    let form = |path: &Path| path.to_str().map(|text| composed_path(text, false));
    form(one).is_some() && form(one) == form(other)
}
