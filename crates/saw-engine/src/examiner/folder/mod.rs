//! A folder on disk, read as main's scan reads a repository: its files, their text and bytes, and
//! what could not be read.

mod gaps;
mod names;
mod reading;
mod source_windows;

use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use saw_platform::files::walk;

use crate::policy::ScanOptions;

pub use gaps::Gaps;
use names::Names;

/// A folder on disk, read as main's scan reads a repository.
#[derive(Debug, Clone)]
pub struct Folder {
    root: PathBuf,
    display: String,
    within: Option<String>,
    include_only: Option<Vec<String>>,
    max_file_bytes: i64,
    left_out: BTreeSet<String>,
    exact: Rc<OnceCell<HashMap<String, PathBuf>>>,
    listed: Rc<OnceCell<Vec<String>>>,
    gaps: Rc<Gaps>,
}

impl Folder {
    /// Open a folder for reading. Takes its root, the name it is shown by, the folder under the
    /// root the walk starts from, when one is named, and the scan's options. Returns the folder.
    pub fn new(root: PathBuf, display: String, within: Option<String>, options: &ScanOptions) -> Folder {
        Folder {
            root,
            display,
            within,
            include_only: None,
            max_file_bytes: options.max_file_bytes,
            left_out: options.exclude_dirs.clone(),
            exact: Rc::default(),
            listed: Rc::default(),
            gaps: Rc::default(),
        }
    }

    /// Return the folder every path is relative to. Returns it.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the name the folder is shown by. Returns it.
    pub fn display(&self) -> &str {
        &self.display
    }

    /// Return what reading the folder could not cover. Returns the record every reading of this
    /// folder shares.
    pub fn gaps(&self) -> &Gaps {
        &self.gaps
    }

    /// List the files to read: the ones this reading was narrowed to, else every file the walk
    /// finds, walking once. Returns their names, relative to the root and written with `/`.
    pub fn files(&self) -> Vec<String> {
        if let Some(names) = &self.include_only {
            return names.clone();
        }
        self.listed.get_or_init(|| self.walk()).clone()
    }

    /// Narrow the reading to some of the folder's files. Takes their names. Returns the narrowed
    /// reading, which records what it cannot read where this one does.
    pub fn narrowed_to(&self, names: Vec<String>) -> Folder {
        Folder { include_only: Some(names), ..self.clone() }
    }

    /// Return the folder read in full, recording what it cannot read where this reading does.
    /// Returns it.
    pub fn unnarrowed(&self) -> Folder {
        Folder { include_only: None, ..self.clone() }
    }

    fn walk(&self) -> Vec<String> {
        let start = self.within.as_ref().map_or_else(|| self.root.clone(), |within| self.root.join(within));
        let found = walk(&self.root, &start, &|name| self.left_out.contains(name));
        for (folder, error) in &found.unwalkable {
            self.gaps.note_unwalkable(&names::name_of(folder).0, error);
        }
        self.gaps.leave_out(found.pruned);
        let names = Names::of(found.files);
        for name in &names.shared {
            self.gaps.record_unread(format!("{name}: more than one file has this name"));
        }
        let _ = self.exact.set(names.exact);
        names.listed
    }

    /// Return the path of a file. Takes its name. Returns the exact path the name was listed for,
    /// else the name under the root without its `.` parts, repeated `/` or trailing `/`.
    fn path_of(&self, name: &str) -> PathBuf {
        if let Some(relative) = self.exact.get().and_then(|exact| exact.get(name)) {
            return self.root.join(relative);
        }
        let mut path = self.root.clone();
        path.extend(Path::new(name).components().filter(|part| *part != Component::CurDir));
        path
    }

    /// Name a path for the operator. Takes the path. Returns it relative to the root, else whole.
    fn shown(&self, path: &Path) -> String {
        path.strip_prefix(&self.root).unwrap_or(path).to_string_lossy().into_owned()
    }
}
