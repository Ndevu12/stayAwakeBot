//! A folder on disk, read as main's scan reads a repository: its files, their text and bytes, and
//! what could not be read.

mod gaps;
mod linked_folders;
mod names;
mod reading;
mod shared_names;
mod source_windows;

use std::cell::{OnceCell, RefCell};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use saw_detect::matchers::FilePath;
use saw_platform::files::walk_by_path;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::policy::{Coverage, FolderReading, ScanOptions};

pub use gaps::{Gaps, GapsMark};
pub use linked_folders::FilesThroughLinks;
pub use names::exact_name;
pub use shared_names::Misnamed;
use names::{Names, path_of_name};

/// Why a folder left out by name in a repository git gave no answer about is not read.
const NOT_LISTED_BY_GIT: &str = "git could not list the files the repository holds there";

/// A folder on disk, read as main's scan reads a repository.
#[derive(Debug, Clone)]
pub struct Folder {
    root: PathBuf,
    display: SurrogateText,
    within: Option<PathBuf>,
    narrowed: Option<Rc<Names>>,
    also_read: Rc<BTreeSet<PathBuf>>,
    max_file_bytes: i64,
    coverage: Coverage,
    walked: Rc<OnceCell<Names>>,
    gaps: Rc<Gaps>,
}

impl Folder {
    /// Open a folder for reading. Takes its root, the current folder when empty, the name it is
    /// shown by, the folder under the root the walk starts from, when one is named, and the scan's
    /// options. Returns the folder.
    pub fn new(root: PathBuf, display: SurrogateText, within: Option<PathBuf>, options: &ScanOptions) -> Folder {
        Folder {
            root: if root.as_os_str().is_empty() { PathBuf::from(".") } else { root },
            display,
            within,
            narrowed: None,
            also_read: Rc::default(),
            max_file_bytes: options.max_file_bytes,
            coverage: Coverage::by_name(options),
            walked: Rc::default(),
            gaps: Rc::default(),
        }
    }

    /// Give the folder read by a coverage decision.
    pub fn covered_by(self, coverage: Coverage) -> Folder {
        Folder { coverage, ..self }
    }

    /// Give the folder read with these files added, in a folder left out by name too.
    pub fn also_reading(self, files: Vec<PathBuf>) -> Folder {
        Folder { also_read: Rc::new(files.into_iter().collect()), ..self }
    }

    /// Return what a reading of the folder covers.
    pub fn coverage(&self) -> &Coverage {
        &self.coverage
    }

    /// Return the folder every path is relative to. Returns it.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the name the folder is shown by. Returns it.
    pub fn display(&self) -> &SurrogateText {
        &self.display
    }

    /// Return the folder walks start from: the named folder under the root, else the root. Returns
    /// it.
    pub fn scan_root(&self) -> PathBuf {
        self.within.as_ref().map_or_else(|| self.root.clone(), |within| self.root.join(within))
    }

    /// Return what reading the folder could not cover. Returns the record every reading of this
    /// folder shares.
    pub fn gaps(&self) -> &Gaps {
        &self.gaps
    }

    /// List the files to read: the ones this reading was narrowed to, else every file one walk finds, every byte kept.
    pub fn files(&self) -> Vec<FilePath> {
        self.names().listed.clone()
    }

    /// Return the names this reading was narrowed to. Returns them, or None for a reading in full.
    pub fn narrowed_names(&self) -> Option<Vec<FilePath>> {
        self.narrowed.as_ref().map(|names| names.listed.clone())
    }

    /// Narrow the reading to some of the folder's files, every byte of each name kept, recording
    /// each name no file can have.
    pub fn narrowed_to(&self, names: Vec<SurrogateText>) -> Folder {
        let names = Names::given(names);
        for name in &names.unnameable {
            self.gaps.record_unread(format!("{}: UnicodeEncodeError", name.shown()));
        }
        Folder { narrowed: Some(Rc::new(names)), ..self.clone() }
    }

    /// Return the folder read in full, recording what it cannot read where this reading does.
    /// Returns it.
    pub fn unnarrowed(&self) -> Folder {
        Folder { narrowed: None, ..self.clone() }
    }

    fn names(&self) -> &Names {
        match &self.narrowed {
            Some(names) => names,
            None => self.walked.get_or_init(|| self.walk()),
        }
    }

    fn walk(&self) -> Names {
        let declared = RefCell::new(BTreeSet::new());
        let unanswered = RefCell::new(Vec::new());
        let found = walk_by_path(&self.root, &self.scan_root(), &|relative, name| match self.coverage.folder(relative, name) {
            FolderReading::Read => false,
            FolderReading::LeftOut => true,
            FolderReading::LeftOutDeclared => {
                declared.borrow_mut().insert(name.to_string());
                true
            }
            FolderReading::LeftOutUnanswered => {
                declared.borrow_mut().insert(name.to_string());
                unanswered.borrow_mut().push(relative.to_path_buf());
                true
            }
        });
        for (folder, error) in &found.unwalkable {
            self.gaps.note_unwalkable(&names::exact_name(folder).with_surrogates_replaced(), error);
        }
        for folder in unanswered.into_inner() {
            self.gaps.record_unread(format!("{}: {NOT_LISTED_BY_GIT}", names::exact_name(&folder).with_surrogates_replaced()));
        }
        self.gaps.leave_out(declared.into_inner());
        let (mut through_links, mut listing) = (Vec::new(), FilesThroughLinks::below(&self.root));
        for link in found.links.iter().filter(|link| !link.left_out && self.coverage.reads_file(&link.path)) {
            match listing.of(&link.path) {
                Ok(files) => through_links.extend(files),
                Err(error) => self.gaps.note_unwalkable(&names::exact_name(&link.path).with_surrogates_replaced(), &error),
            }
        }
        let is_a_file = |path: &Path| self.root.join(path).symlink_metadata().is_ok_and(|found| !found.is_dir());
        let mut files: Vec<PathBuf> = found.files.into_iter().filter(|file| self.coverage.reads_file(file)).chain(through_links).collect();
        let walked: BTreeSet<&PathBuf> = files.iter().collect();
        let added: Vec<PathBuf> = self.also_read.iter().filter(|file| !walked.contains(file) && is_a_file(file)).cloned().collect();
        files.extend(added);
        Names::of(files)
    }

    /// Return the path a file's exact name writes under the root, `.` parts, repeated `/` and a
    /// trailing `/` dropped, or None for a name no file can have.
    pub(crate) fn path_of(&self, name: &FilePath) -> Option<PathBuf> {
        let relative = path_of_name(name.exact())?;
        let mut path = self.root.clone();
        path.extend(relative.components().filter(|part| *part != Component::CurDir));
        Some(path)
    }

    /// Name a path for the operator. Takes the path. Returns it relative to the root, else whole.
    pub(crate) fn shown(&self, path: &Path) -> String {
        path.strip_prefix(&self.root).unwrap_or(path).to_string_lossy().into_owned()
    }
}
