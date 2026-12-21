//! One stored version of each path a repository's history holds, read by its real path as main
//! reads a round of history: its bytes, or the Git LFS object a checkout puts in its place.

mod lfs;
mod reading;
mod target;

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use saw_detect::matchers::FilePath;
use saw_git::history::GitHistory;

use crate::examiner::folder::Gaps;
use crate::examiner::history_notes::HistoryNotes;
use crate::examiner::local::GitAccess;
use crate::policy::ScanOptions;
use saw_platform::deadline::Deadline;

/// What a reading of stored versions shares with the reading of what a checkout of them also
/// holds: what could not be read, and each version's size.
#[derive(Default)]
struct Shared {
    gaps: Gaps,
    sizes: RefCell<HashMap<String, u64>>,
}

/// What reading the versions found about Git LFS: the object read in place of a version, by the
/// version's id, and what a checkout holds that was not read.
#[derive(Default)]
struct LfsFound {
    objects: RefCell<HashMap<String, PathBuf>>,
    held: RefCell<HashMap<String, Option<PathBuf>>>,
    store: OnceCell<Option<PathBuf>>,
    objects_beside: RefCell<BTreeMap<String, PathBuf>>,
    blobs_beside: RefCell<BTreeSet<String>>,
    kept_elsewhere: RefCell<BTreeSet<String>>,
}

/// One stored version of each path, read through the interface the matchers read a folder by.
pub struct StoredVersions<'a> {
    root: PathBuf,
    access: GitAccess<'a>,
    options: ScanOptions,
    versions: Vec<(String, String)>,
    id_of: HashMap<String, String>,
    links: BTreeMap<String, Vec<String>>,
    reads_git_lfs: bool,
    merge_scope: Option<Vec<String>>,
    history: GitHistory<'a>,
    shared: Rc<Shared>,
    lfs: LfsFound,
    notes: HistoryNotes,
    set_aside: RefCell<BTreeSet<FilePath>>,
    deadline: Deadline,
}

impl<'a> StoredVersions<'a> {
    /// Read one round: the version at that place of each path's stored versions. Takes the
    /// repository, the git to ask, the scan's options, each path's versions, the round and the links.
    pub fn round(
        root: &Path,
        access: GitAccess<'a>,
        options: &ScanOptions,
        versions: &[(String, Vec<String>)],
        index: usize,
        links: BTreeMap<String, Vec<String>>,
    ) -> StoredVersions<'a> {
        let chosen = versions.iter().filter_map(|(path, ids)| ids.get(index).map(|id| (path.clone(), id.clone()))).collect();
        StoredVersions::of(root, access, options, chosen, links, Rc::default())
    }

    fn of(
        root: &Path,
        access: GitAccess<'a>,
        options: &ScanOptions,
        versions: Vec<(String, String)>,
        links: BTreeMap<String, Vec<String>>,
        shared: Rc<Shared>,
    ) -> StoredVersions<'a> {
        StoredVersions {
            root: root.to_path_buf(),
            access,
            options: options.clone(),
            id_of: versions.iter().cloned().collect(),
            versions,
            links,
            reads_git_lfs: true,
            merge_scope: None,
            history: GitHistory::new(root, access.git, access.pass, access.scratch).sharing(access.copies),
            shared,
            lfs: LfsFound::default(),
            notes: HistoryNotes::default(),
            set_aside: RefCell::default(),
            deadline: Deadline::none(),
        }
    }

    /// Leave the repository's merges unchecked in this reading, for a round only the commits' payload check reads.
    pub fn without_merges(self) -> StoredVersions<'a> {
        StoredVersions { merge_scope: Some(Vec::new()), ..self }
    }

    /// Judge only the merges named, in this reading.
    pub fn with_merges(self, merges: Vec<String>) -> StoredVersions<'a> {
        StoredVersions { merge_scope: Some(merges), ..self }
    }

    /// Stop the reading at a deadline.
    pub fn until(self, deadline: Deadline) -> StoredVersions<'a> {
        StoredVersions { deadline, ..self }
    }

    /// Build the reading of what a checkout of these versions also holds: a Git LFS object read as
    /// its version's bytes, or a version's bytes read as its object. Returns it, or None.
    pub fn beside(&self) -> Option<StoredVersions<'a>> {
        let objects_beside = self.lfs.objects_beside.borrow();
        let blobs_beside = self.lfs.blobs_beside.borrow();
        if objects_beside.is_empty() && blobs_beside.is_empty() {
            return None;
        }
        let of_blobs = self.versions.iter().filter(|(_, id)| blobs_beside.contains(id)).map(|(path, _)| path);
        let paths: BTreeSet<&String> = objects_beside.keys().chain(of_blobs).collect();
        let versions = paths.into_iter().map(|path| (path.clone(), self.id_of[path].clone())).collect();
        let mut beside = StoredVersions::of(&self.root, self.access, &self.options, versions, BTreeMap::new(), Rc::clone(&self.shared));
        beside.reads_git_lfs = false;
        beside.deadline = self.deadline;
        beside.merge_scope = Some(Vec::new());
        *beside.lfs.objects.get_mut() = objects_beside.iter().map(|(path, object)| (self.id_of[path].clone(), object.clone())).collect();
        Some(beside)
    }

    /// Return the repository the versions are read from. Returns its root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Count the paths read. Returns how many.
    pub fn len(&self) -> usize {
        self.versions.len()
    }

    /// Tell whether no path is read. Returns the answer.
    pub fn is_empty(&self) -> bool {
        self.versions.is_empty()
    }

    /// List the paths read, set aside or not. Returns them in order.
    pub fn paths(&self) -> Vec<String> {
        self.versions.iter().map(|(path, _)| path.clone()).collect()
    }

    /// Return what could not be read, by this reading and the one beside it. Returns it in order.
    pub fn read_errors(&self) -> Vec<String> {
        self.shared.gaps.read_errors()
    }

    /// Return the notes on what the reading did not cover. Returns them in order.
    pub fn coverage_notes(&self) -> Vec<String> {
        self.shared.gaps.coverage_notes()
    }

    /// List the notes on merges past the most the scan checks. Returns them.
    pub fn merges_left_unchecked(&self) -> Vec<String> {
        self.notes.merges_left_unchecked.borrow().clone()
    }

    /// List the paths whose version names a Git LFS object the repository does not keep. Returns them.
    pub fn kept_elsewhere(&self) -> BTreeSet<String> {
        self.lfs.kept_elsewhere.borrow().clone()
    }

    fn record_unread_version(&self, path: &str) {
        self.shared.gaps.record_unread(path.to_string());
    }
}
