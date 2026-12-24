//! Lists what git holds in the folder a target reads: in its repository, and in each repository below it.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use saw_git::exec_surface::config::Reader;
use saw_git::waiting::is_git_directory;
use saw_git::working_tree::listed_entries::{Entries, Entry, head_entries, index_entries};
use saw_platform::files::{path_of_bytes, path_of_text};
use saw_utils::encodings::surrogate_text::{SurrogateText, joined};

use super::{GitAccess, LocalTarget};
use crate::examiner::folder::exact_name;

/// What git lists for one file, a conflict's stages among them, and the repository that holds it.
pub(super) struct Listed {
    pub repository: PathBuf,
    pub stages: Vec<Entry>,
}

/// One repository: its place in the folder, the files it tracks, and their entries where they were read with the names.
struct Repository {
    place: PathBuf,
    tracked: Vec<PathBuf>,
    entries: Option<Entries>,
}

/// The repositories in the folder a target reads, and those whose index git could not read.
#[derive(Default)]
pub(super) struct GitListings {
    root: PathBuf,
    repositories: Vec<Repository>,
    pub unlisted: Vec<PathBuf>,
}

impl GitListings {
    /// Name every file they track, by its path in the folder.
    pub fn tracked(&self) -> HashSet<PathBuf> {
        self.repositories.iter().flat_map(|repository| repository.tracked.iter().cloned()).collect()
    }

    /// Give what git lists for each file, by its exact name in the folder, every version for one that two repositories track.
    pub fn entries(self, access: GitAccess<'_>) -> HashMap<SurrogateText, Listed> {
        let mut every = HashMap::new();
        for Repository { place, entries, .. } in self.repositories {
            let repository = self.root.join(&place);
            for (name, stages) in entries.or_else(|| index_entries(access.git, &repository)).unwrap_or_default() {
                let listed = every.entry(under(&place, &name)).or_insert_with(|| Listed { repository: repository.clone(), stages: Vec::new() });
                let others: Vec<_> = stages.into_iter().filter(|stage| !listed.stages.contains(stage)).collect();
                listed.stages.extend(others);
            }
        }
        every
    }

    /// Add a repository by its index, or by its last commit where the index is damaged, missing or empty.
    fn add(&mut self, access: GitAccess<'_>, place: PathBuf) {
        let repository = self.root.join(&place);
        let answers = !access.pass.is_some_and(|pass| pass.would_wait(access.git, &repository));
        let index = if answers { index_entries(access.git, &repository) } else { None };
        if index.is_none() {
            self.unlisted.push(place.clone());
        }
        let committed = || if answers { head_entries(access.git, &repository) } else { None };
        let entries = index.filter(|entries| !entries.is_empty()).or_else(committed).unwrap_or_default();
        let tracked = entries.keys().filter_map(|name| path_of_text(&under(&place, name))).collect();
        self.repositories.push(Repository { place, tracked, entries: Some(entries) });
    }
}

impl LocalTarget<'_> {
    /// List what git holds here. Beyond the names a reading of a whole repository already has, git is asked only on a disk that may take two names for one.
    pub(super) fn git_listings(&self, access: GitAccess<'_>) -> GitListings {
        let root = self.folder.root();
        let mut found = GitListings { root: root.to_path_buf(), ..GitListings::default() };
        let known: Vec<PathBuf> = self.folder.coverage().tracked_names().iter().filter_map(|name| path_of_bytes(name)).collect();
        let named = !known.is_empty();
        if named {
            found.repositories.push(Repository { place: PathBuf::new(), tracked: known, entries: None });
        }
        if !self.folder.may_take_two_names_for_one() {
            return found;
        }
        if !named && (self.is_repo || holds_a_repository(access, root)) {
            found.add(access, PathBuf::new());
        }
        if self.folder.narrowed_names().is_none() {
            self.repositories_below(access).into_iter().for_each(|place| found.add(access, place));
        }
        found
    }

    /// Find each repository below the folder that holds a file this reading lists: a submodule checked out there, or another repository.
    fn repositories_below(&self, access: GitAccess<'_>) -> Vec<PathBuf> {
        let files: Vec<PathBuf> = self.folder.files().iter().filter_map(|name| path_of_text(name.exact())).collect();
        let folders: BTreeSet<&Path> = files.iter().flat_map(|file| file.ancestors().skip(1)).filter(|folder| !folder.as_os_str().is_empty()).collect();
        folders.into_iter().filter(|place| holds_a_repository(access, &self.folder.root().join(place))).map(Path::to_path_buf).collect()
    }
}

fn holds_a_repository(access: GitAccess<'_>, folder: &Path) -> bool {
    Reader::new(access.git, access.pass).git_dir_of(folder).is_some_and(|git_dir| is_git_directory(&git_dir))
}

/// Name a repository's file by its path in the folder.
fn under(place: &Path, name: &SurrogateText) -> SurrogateText {
    if place.as_os_str().is_empty() { name.clone() } else { joined([exact_name(place).view(), name.view()], "/") }
}
