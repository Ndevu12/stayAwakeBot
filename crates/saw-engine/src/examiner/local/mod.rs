//! A local folder the matchers read: its files, its links, its git history and what git runs for
//! it.

mod links;
mod target;

use std::cell::RefCell;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use saw_detect::dependencies::installed::ScanPlace;
use saw_detect::matchers::git_exec_surface::ExecSurface;
use saw_detect::matchers::git_history::git::GitHistory;
use saw_platform::files::LocalDisk;
use saw_platform::programs::git::{Git, Pass};
use saw_platform::sandbox::scratch::Scratch;

use crate::examiner::folder::Folder;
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
    options: ScanOptions,
    names_one_file: bool,
    git: Option<GitAccess<'a>>,
    history: Option<GitHistory<'a>>,
    exec_surface: Option<ExecSurface>,
    disk: LocalDisk,
    #[cfg(unix)]
    installed: ScanPlace,
    merges_left_unchecked: RefCell<Vec<String>>,
    replay_warnings: RefCell<Vec<String>>,
}

impl<'a> LocalTarget<'a> {
    /// Build the target. Takes the folder, the scan's options, the home folder and the git to ask,
    /// None for a scan that asks none. Returns the target.
    pub fn new(folder: Folder, options: &ScanOptions, home: PathBuf, git: Option<GitAccess<'a>>) -> LocalTarget<'a> {
        let history = git.map(|access| GitHistory::new(folder.root(), access.git, access.pass, access.scratch));
        LocalTarget {
            #[cfg(unix)]
            installed: ScanPlace::new(folder.root().to_path_buf(), folder.scan_root(), options.exclude_dirs.clone()),
            folder,
            options: options.clone(),
            names_one_file: false,
            git,
            history,
            exec_surface: None,
            disk: LocalDisk::new(home),
            merges_left_unchecked: RefCell::default(),
            replay_warnings: RefCell::default(),
        }
    }

    /// Mark the target as naming one file, the one its folder is narrowed to. Returns it.
    pub fn naming_one_file(self) -> LocalTarget<'a> {
        LocalTarget { names_one_file: true, ..self }
    }

    /// Give the target what git runs for its repository. Takes the surface. Returns the target.
    pub fn with_exec_surface(self, surface: ExecSurface) -> LocalTarget<'a> {
        LocalTarget { exec_surface: Some(surface), ..self }
    }

    /// Return the folder the target reads. Returns it.
    pub fn folder(&self) -> &Folder {
        &self.folder
    }

    /// List the notes on merges past the most the scan checks. Returns them.
    pub fn merges_left_unchecked(&self) -> Vec<String> {
        self.merges_left_unchecked.borrow().clone()
    }

    /// List the warnings given when no repository could be made to replay merges in. Returns them.
    pub fn replay_warnings(&self) -> Vec<String> {
        self.replay_warnings.borrow().clone()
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
