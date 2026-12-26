//! A local folder the matchers read: its files, its links, its git history and what git runs for
//! it.

mod finishing;
mod git_listings;
mod held_in_git;
mod links;
mod target;

use std::cell::{OnceCell, RefCell};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::rc::Rc;

use saw_detect::dependencies::installed::ScanPlace;
use saw_detect::matchers::FilePath;
use saw_detect::matchers::git_exec_surface::ExecSurface;
use saw_platform::deadline::Deadline;
use saw_platform::files::{LocalDisk, StandsIn};
use saw_git::history::GitHistory;
use saw_git::history::shared_copies::SharedCopies;
use saw_git::{Git, Pass};
use saw_platform::sandbox::scratch::Scratch;


use crate::examiner::folder::{Folder, GapsMark};
use crate::examiner::history_notes::HistoryNotes;
use crate::examiner::stored_tree::StoredTree;
use crate::planner::{HeldApart, SettingsOf};
use crate::policy::ScanOptions;

pub use held_in_git::HeldInGit;

/// The git a local target asks about its repository.
#[derive(Clone, Copy)]
pub struct GitAccess<'a> {
    /// The git handle.
    pub git: &'a Git,
    /// The pass the scan runs in, None for none.
    pub pass: Option<&'a Pass>,
    /// The run's scratch area, where merges are replayed.
    pub scratch: &'a Scratch,
    /// The scan's one copy of each repository's objects its merges are replayed over, None to copy for each replay.
    pub copies: Option<&'a SharedCopies<'a>>,
}

/// A local folder the matchers read.
pub struct LocalTarget<'a> {
    folder: Folder,
    stored: Option<StoredTree<'a>>,
    options: ScanOptions,
    names_one_file: bool,
    reads_named_files_only: bool,
    is_repo: bool,
    git: Option<GitAccess<'a>>,
    history: Option<GitHistory<'a>>,
    exec_surface: OnceCell<Option<ExecSurface>>,
    home: PathBuf,
    disk: LocalDisk,
    installed: ScanPlace,
    notes: Rc<HistoryNotes>,
    set_aside: Rc<RefCell<BTreeSet<FilePath>>>,
    deadline: Deadline,
    merge_scope: Option<Vec<String>>,
    history_at: Option<RepositoryAt>,
    git_dir: Option<PathBuf>,
    stands_in: Option<StandsIn>,
    held_apart: Vec<HeldApart>,
    held_in_git: OnceCell<Rc<HeldInGit<'a>>>,
    git_before_disk: bool,
    lockfiles_beside: Vec<FilePath>,
}

/// The repository whose history a target's examination reads, and the revision it is read at.
#[derive(Clone)]
struct RepositoryAt {
    repository: PathBuf,
    revision: String,
    settings_of: SettingsOf,
}

/// How much a target's records held at one moment.
#[derive(Debug, Clone, Copy)]
pub struct TargetMark {
    gaps: GapsMark,
    merges_left_unchecked: usize,
    replay_warnings: usize,
}

impl<'a> LocalTarget<'a> {
    /// Build the target. Takes the folder, the scan's options, the home folder and the git to ask,
    /// None for a scan that asks none. Returns the target.
    pub fn new(folder: Folder, options: &ScanOptions, home: PathBuf, git: Option<GitAccess<'a>>) -> LocalTarget<'a> {
        LocalTarget::sharing(folder, options, home, git, Rc::default(), Rc::default())
    }

    fn sharing(
        folder: Folder,
        options: &ScanOptions,
        home: PathBuf,
        git: Option<GitAccess<'a>>,
        notes: Rc<HistoryNotes>,
        set_aside: Rc<RefCell<BTreeSet<FilePath>>>,
    ) -> LocalTarget<'a> {
        let history = git.map(|access| GitHistory::new(folder.root(), access.git, access.pass, access.scratch).sharing(access.copies));
        LocalTarget {
            installed: ScanPlace::new(folder.root().to_path_buf(), folder.scan_root(), folder.coverage().installed_left_out()),
            folder,
            stored: None,
            options: options.clone(),
            names_one_file: false,
            reads_named_files_only: false,
            is_repo: true,
            git,
            history,
            exec_surface: OnceCell::new(),
            disk: LocalDisk::new(home.clone()),
            home,
            notes,
            set_aside,
            deadline: Deadline::none(),
            merge_scope: None,
            history_at: None,
            git_dir: None,
            stands_in: None,
            held_apart: Vec::new(),
            held_in_git: OnceCell::new(),
            git_before_disk: false,
            lockfiles_beside: Vec::new(),
        }
    }

    /// Return the target read in full: the same folder without the files it was narrowed to,
    /// recording where this one records, or the named file for a target naming one. Returns it.
    pub fn unnarrowed(&self) -> LocalTarget<'a> {
        let folder = if self.names_one_file || self.reads_named_files_only { self.folder.clone() } else { self.folder.unnarrowed() };
        let whole = LocalTarget::sharing(folder, &self.options, self.home.clone(), self.git, Rc::clone(&self.notes), Rc::clone(&self.set_aside));
        let held_in_git = if self.names_one_file { self.held_in_git.clone() } else { OnceCell::new() };
        let whole = LocalTarget { names_one_file: self.names_one_file, reads_named_files_only: self.reads_named_files_only, held_in_git, is_repo: self.is_repo, exec_surface: self.exec_surface.clone(), stored: self.stored.clone(), deadline: self.deadline, merge_scope: self.merge_scope.clone(), git_dir: self.git_dir.clone(), lockfiles_beside: self.lockfiles_beside.clone(), held_apart: self.held_apart.clone(), git_before_disk: self.git_before_disk, ..whole };
        match &self.history_at {
            Some(at) => whole.reading_history_of(at.repository.clone(), at.revision.clone(), at.settings_of.clone()),
            None => whole,
        }
    }

    /// Give the folder whose git settings and hooks apply: the copy when its settings are its own, else the repository it stands for.
    pub fn git_folder(&self) -> &std::path::Path {
        match &self.history_at {
            Some(at) if at.settings_of != SettingsOf::TheCopy => at.repository.as_path(),
            _ => self.folder.root(),
        }
    }

    /// Read the history of another repository at a revision in place of the folder's own, with the
    /// git settings and hooks of the one named.
    pub fn reading_history_of(self, repository: PathBuf, revision: String, settings_of: SettingsOf) -> LocalTarget<'a> {
        let history = self.git.map(|access| GitHistory::new(&repository, access.git, access.pass, access.scratch).sharing(access.copies).at_revision(revision.clone()));
        let stands_in = match &settings_of {
            SettingsOf::ACheckout(stands_in) | SettingsOf::ABareRepository(stands_in) => Some(stands_in.clone()),
            SettingsOf::TheRepository | SettingsOf::TheCopy => None,
        };
        let disk = LocalDisk::new(self.home.clone());
        let disk = match &settings_of {
            SettingsOf::ACheckout(stands_in) => disk.with_a_copy_in_place(stands_in.clone()),
            _ => disk,
        };
        LocalTarget { history, history_at: Some(RepositoryAt { repository, revision, settings_of }), stands_in, disk, ..self }
    }

    /// Leave a file out of every reading of the target. Takes its name.
    pub fn set_aside(&self, name: FilePath) {
        self.set_aside.borrow_mut().insert(name);
    }

    /// Tell whether a file is left out of every reading of the target. Takes its name. Returns the
    /// answer.
    pub fn is_set_aside(&self, name: &FilePath) -> bool {
        self.set_aside.borrow().contains(name)
    }

    /// Mark how much the target's records hold. Returns the mark.
    pub fn mark(&self) -> TargetMark {
        TargetMark {
            gaps: self.folder.gaps().mark(),
            merges_left_unchecked: self.notes.merges_left_unchecked.borrow().len(),
            replay_warnings: self.notes.replay_warnings.borrow().len(),
        }
    }

    /// Drop what the target recorded after a mark. Takes the mark.
    pub fn rewind(&self, mark: TargetMark) {
        self.folder.gaps().rewind(mark.gaps);
        self.notes.merges_left_unchecked.borrow_mut().truncate(mark.merges_left_unchecked);
        self.notes.replay_warnings.borrow_mut().truncate(mark.replay_warnings);
    }

    /// Check only the given merges of the target's history, every merge for none.
    pub fn with_merge_scope(self, merge_scope: Option<Vec<String>>) -> LocalTarget<'a> {
        LocalTarget { merge_scope, ..self }
    }

    /// Stop the target's reading at a deadline.
    pub fn until(self, deadline: Deadline) -> LocalTarget<'a> {
        LocalTarget { deadline, ..self }
    }

    /// Give the target the lockfiles the project holds beside the folder's files, by name.
    pub fn with_lockfiles_beside(self, lockfiles_beside: Vec<FilePath>) -> LocalTarget<'a> {
        LocalTarget { lockfiles_beside, ..self }
    }

    /// Mark the target as naming one file, the one its folder is narrowed to. Returns it.
    pub fn naming_one_file(self) -> LocalTarget<'a> {
        LocalTarget { names_one_file: true, ..self }
    }

    /// Keep every check to the files its folder is narrowed to, whatever else the folder holds.
    pub fn reading_named_files_only(self) -> LocalTarget<'a> {
        LocalTarget { reads_named_files_only: true, ..self }
    }

    /// Ask the git folder given what git tracks here, whatever repository the folder itself names.
    pub fn tracked_in(self, git_dir: PathBuf) -> LocalTarget<'a> {
        LocalTarget { git_dir: Some(git_dir), ..self }
    }

    /// Read the files the target's repository holds at HEAD in place of the files on disk. Takes the
    /// reading. Returns the target.
    pub fn reading_the_stored_tree(self, tree: StoredTree<'a>) -> LocalTarget<'a> {
        LocalTarget { stored: Some(tree), ..self }
    }

    /// Give the target what git runs for its repository, in place of reading it with git. Takes the
    /// surface. Returns the target.
    pub fn with_exec_surface(self, surface: ExecSurface) -> LocalTarget<'a> {
        LocalTarget { exec_surface: OnceCell::from(Some(surface)), ..self }
    }

    /// Leave the git settings of a clone saw made out of the reading.
    pub fn without_git_settings(self) -> LocalTarget<'a> {
        LocalTarget { exec_surface: OnceCell::from(None), ..self }
    }

    /// Return the folder the target reads. Returns it.
    pub fn folder(&self) -> &Folder {
        &self.folder
    }

    /// List the notes on merges past the most the scan checks. Returns them.
    pub fn merges_left_unchecked(&self) -> Vec<String> {
        self.notes.merges_left_unchecked.borrow().clone()
    }

    /// List the warnings given when no repository could be made to replay merges in. Returns them.
    pub fn replay_warnings(&self) -> Vec<String> {
        self.notes.replay_warnings.borrow().clone()
    }
}
