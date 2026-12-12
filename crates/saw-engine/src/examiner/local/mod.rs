//! A local folder the matchers read: its files, its links, its git history and what git runs for
//! it.

mod links;
mod target;

use std::cell::{OnceCell, RefCell};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;

#[cfg(unix)]
use saw_detect::dependencies::installed::ScanPlace;
use saw_detect::matchers::git_exec_surface::ExecSurface;
use saw_detect::matchers::git_history::git::GitHistory;
use saw_platform::files::LocalDisk;
use saw_platform::programs::git::{Git, Pass};
use saw_platform::sandbox::scratch::Scratch;

use crate::examiner::checkout::checkout_evidence;
use crate::examiner::dating::date_findings;
use crate::judge::{CheckoutEvidence, Judgement};

use crate::examiner::folder::{Folder, GapsMark};
use crate::examiner::stored_tree::StoredTree;
use crate::policy::ScanOptions;

/// The git a local target asks about its repository.
#[derive(Clone, Copy)]
pub struct GitAccess<'a> {
    /// The git handle.
    pub git: &'a Git,
    /// The pass the scan runs in, None for none.
    pub pass: Option<&'a Pass>,
    /// The run's scratch area, where merges are replayed.
    pub scratch: &'a Scratch,
}

/// A local folder the matchers read.
pub struct LocalTarget<'a> {
    folder: Folder,
    stored: Option<StoredTree<'a>>,
    options: ScanOptions,
    names_one_file: bool,
    git: Option<GitAccess<'a>>,
    history: Option<GitHistory<'a>>,
    exec_surface: OnceCell<Option<ExecSurface>>,
    home: PathBuf,
    disk: LocalDisk,
    #[cfg(unix)]
    installed: ScanPlace,
    notes: Rc<HistoryNotes>,
    set_aside: Rc<RefCell<BTreeSet<String>>>,
}

/// The notes the history matcher leaves beside its findings, shared by every reading of a target.
#[derive(Debug, Default)]
struct HistoryNotes {
    merges_left_unchecked: RefCell<Vec<String>>,
    replay_warnings: RefCell<Vec<String>>,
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
        set_aside: Rc<RefCell<BTreeSet<String>>>,
    ) -> LocalTarget<'a> {
        let history = git.map(|access| GitHistory::new(folder.root(), access.git, access.pass, access.scratch));
        LocalTarget {
            #[cfg(unix)]
            installed: ScanPlace::new(folder.root().to_path_buf(), folder.scan_root(), options.exclude_dirs.clone()),
            folder,
            stored: None,
            options: options.clone(),
            names_one_file: false,
            git,
            history,
            exec_surface: OnceCell::new(),
            disk: LocalDisk::new(home.clone()),
            home,
            notes,
            set_aside,
        }
    }

    /// Return the target read in full: the same folder without the files it was narrowed to,
    /// recording where this one records, or the named file for a target naming one. Returns it.
    pub fn unnarrowed(&self) -> LocalTarget<'a> {
        let folder = if self.names_one_file { self.folder.clone() } else { self.folder.unnarrowed() };
        let whole = LocalTarget::sharing(folder, &self.options, self.home.clone(), self.git, Rc::clone(&self.notes), Rc::clone(&self.set_aside));
        LocalTarget { names_one_file: self.names_one_file, exec_surface: self.exec_surface.clone(), stored: self.stored.clone(), ..whole }
    }

    /// Leave a file out of every reading of the target. Takes its name.
    pub fn set_aside(&self, name: String) {
        self.set_aside.borrow_mut().insert(name);
    }

    /// Tell whether a file is left out of every reading of the target. Takes its name. Returns the
    /// answer.
    pub fn is_set_aside(&self, name: &str) -> bool {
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

    /// Mark the target as naming one file, the one its folder is narrowed to. Returns it.
    pub fn naming_one_file(self) -> LocalTarget<'a> {
        LocalTarget { names_one_file: true, ..self }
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

    /// Read what the target's checkout holds beside its files. Returns the evidence, or None for a
    /// target naming one file.
    pub fn checkout_evidence(&self) -> Option<CheckoutEvidence> {
        (!self.names_one_file).then(|| checkout_evidence(&self.folder.scan_root(), self.git))
    }

    /// Date the findings of the target's judgement from its repository's history. Takes the
    /// judgement. Leaves a target naming one file, or read without git, undated.
    pub fn date(&self, judgement: &mut Judgement) {
        if let (false, Some(access)) = (self.names_one_file, self.git) {
            judgement.date_findings(|findings| date_findings(findings, &self.folder.scan_root(), access));
        }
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

/// Write a path in the form the matchers compare. Takes the path. Returns its text, each byte that
/// is not UTF-8 written U+FFFD.
#[cfg(unix)]
fn written(path: &Path) -> String {
    saw_platform::files::path_text(path).with_surrogates_replaced()
}

/// Write a path in the form the matchers compare. Takes the path. Returns its text.
#[cfg(not(unix))]
fn written(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
