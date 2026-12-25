//! Reads what each ecosystem has installed inside a scanned folder: the packages, the files changed
//! since they were installed and each package's own source files.

pub mod layout;
mod manifest;
mod metadata;
mod npm;
mod npm_entries;
mod owners;
mod python;
mod record;
mod source_walk;

use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};

use saw_platform::files::path_text;
use saw_platform::system_paths::PurePath;
use saw_utils::csv::CsvError;
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};
use saw_utils::json::reading::JsonError;
use saw_utils::posix_paths::PurePosixPath;

use crate::tool_names::is_named;

pub use npm::NpmInstalledTree;
pub use python::{NameNormalizer, PythonInstalledTree, RecordOpener};

/// How deep a walk of an installed tree goes before it stops.
const MAX_TREE_DEPTH: usize = 8;

/// One package installed on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledPackage {
    pub ecosystem: &'static str,
    pub name: SurrogateText,
    pub version: Option<SurrogateText>,
    /// The package's manifest, relative to the scanned folder.
    pub path: SurrogateText,
    /// The install-time scripts the manifest declares, in the order npm runs them, or None.
    pub hooks: Option<Vec<(&'static str, SurrogateText)>>,
    /// The files that run when the package is loaded or run, relative to the scanned folder.
    pub entries: Vec<SurrogateText>,
}

/// One installed file whose bytes differ from what its package recorded at install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TamperedFile {
    pub ecosystem: &'static str,
    pub package: SurrogateText,
    /// The file, relative to the scanned folder.
    pub path: SurrogateText,
    /// The RECORD file its package wrote, relative to the scanned folder.
    pub record: Option<SurrogateText>,
    pub detail: &'static str,
}

/// The packages of one install, with the project the install belongs to when it is a link to an
/// install outside the scanned folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installation {
    pub owner: Option<PathBuf>,
    /// The folder of the owning project the install sits in.
    pub folder: Option<SurrogateText>,
    pub packages: Vec<InstalledPackage>,
}

/// Why reading an installed tree stopped, where main raises and lets the error through.
#[derive(Debug)]
pub enum InstalledError {
    /// A manifest main's JSON reader raises on beyond the errors it catches.
    Manifest { path: PathBuf, error: JsonError },
    /// A RECORD file main's CSV reader raises on.
    Record { path: PathBuf, error: CsvError },
    /// A folder entry whose kind could not be read.
    EntryKind { path: PathBuf, error: std::io::Error },
    /// A RECORD row naming a file with a NUL in its name, which main's `stat` refuses.
    NulInName { record: PathBuf },
    /// A file named outside the folder its path is written relative to.
    NotUnderRoot { path: SurrogateText },
    /// The working folder could not be read, to make a path absolute.
    WorkingFolder(std::io::Error),
}

impl fmt::Display for InstalledError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InstalledError::Manifest { path, error } => write!(formatter, "{}: {error}", path.display()),
            InstalledError::Record { path, error } => write!(formatter, "{}: {error}", path.display()),
            InstalledError::EntryKind { path, error } => write!(formatter, "{}: {error}", path.display()),
            InstalledError::NulInName { record } => write!(formatter, "{}: embedded null byte", record.display()),
            InstalledError::NotUnderRoot { path } => write!(formatter, "{} is not under the scanned folder", path.with_surrogates_replaced()),
            InstalledError::WorkingFolder(error) => write!(formatter, "the working folder: {error}"),
        }
    }
}

impl std::error::Error for InstalledError {}

/// The folder a scan reads installed trees in.
#[derive(Debug)]
pub struct ScanPlace {
    /// The folder every path is written relative to.
    pub root: PathBuf,
    /// Where each walk starts: the root, or the one folder of it the scan is confined to.
    pub scan_root: PathBuf,
    /// The folder names the scan leaves out.
    pub exclude_dirs: BTreeSet<String>,
    root_path: PurePath,
    site_packages: OnceCell<Vec<PathBuf>>,
}

impl ScanPlace {
    /// Describe a scanned folder. Takes the root paths are written relative to, the folder walks
    /// start in and the folder names left out. Returns it.
    pub fn new(root: PathBuf, scan_root: PathBuf, exclude_dirs: BTreeSet<String>) -> ScanPlace {
        let root_path = PurePath::new(&path_text(&root).code_points());
        ScanPlace { root, scan_root, exclude_dirs, root_path, site_packages: OnceCell::new() }
    }

    /// Write a path relative to the root. Takes the path. Returns its text, or None when it is not
    /// under the root.
    fn relative_text(&self, path: &Path) -> Option<SurrogateText> {
        self.relative_text_of(&path_text(path).code_points())
    }

    /// Write a path's text relative to the root. Takes the text. Returns it, or None when it is not
    /// under the root.
    fn relative_text_of(&self, text: &[u32]) -> Option<SurrogateText> {
        PurePath::new(text).relative_to(&self.root_path).map(|relative| text_of_code_points(&relative.text()))
    }
}

/// Hold a path's code points as the text Python holds for it. Takes them. Returns Rust text when it
/// can hold every one, else the code points.
fn text_of_code_points(points: &[u32]) -> SurrogateText {
    let mut text = SurrogateTextBuilder::default();
    for point in points {
        text.push_code_point(*point);
    }
    text.finish()
}

/// One ecosystem's installed tree inside a scanned folder.
pub trait InstalledTree {
    /// Name the ecosystem. Returns it.
    fn ecosystem(&self) -> &'static str;

    /// Tell whether the packages read can be checked against the lockfiles. Returns the answer.
    fn ghost_reconcilable(&self) -> bool {
        true
    }

    /// Name the folder a package manager installs packages into. Returns it, or None.
    fn installed_dir(&self) -> Option<&'static str> {
        None
    }

    /// Read the installed packages. Takes the scanned folder. Returns them, none when nothing is
    /// installed, or the error main lets through.
    fn read(&self, place: &ScanPlace) -> Result<Vec<InstalledPackage>, InstalledError>;

    /// Group the installed packages by the install they belong to. Takes the scanned folder.
    /// Returns one installation of every package read, with no owner, or the error main lets
    /// through.
    fn installations(&self, place: &ScanPlace) -> Result<Vec<Installation>, InstalledError> {
        Ok(vec![Installation { owner: None, folder: None, packages: self.read(place)? }])
    }

    /// Name the folder an installed package belongs to: the one holding the install folder it sits
    /// in. Takes the package's path. Returns that folder, `.` for the top of the scanned folder or
    /// when this tree has no install folder.
    fn install_folder(&self, path: &SurrogateText) -> SurrogateText {
        let parsed = PurePosixPath::new(&path.code_points());
        let Some(index) = self.installed_dir().and_then(|installed| parsed.parts().iter().position(|part| names_the_installed_dir(part, installed))) else {
            return SurrogateText::Text(".".to_string());
        };
        text_of_code_points(&parsed.first_parts(index).text())
    }

    /// Find the installed files whose bytes differ from what their package recorded at install.
    /// Takes the scanned folder. Returns them, none for an ecosystem that records nothing, or the
    /// error main lets through.
    fn tampered(&self, _place: &ScanPlace) -> Result<Vec<TamperedFile>, InstalledError> {
        Ok(Vec::new())
    }

    /// List a package's own source files, one at a time. Takes the scanned folder, the package and
    /// the flag to set when the walk stops at its cap. Returns their paths relative to the scanned
    /// folder, none for an ecosystem whose source is not read.
    fn source_files<'a>(&'a self, _place: &'a ScanPlace, _package: &InstalledPackage, _truncated: &'a mut bool) -> Box<dyn Iterator<Item = SurrogateText> + 'a> {
        Box::new(std::iter::empty())
    }
}

/// Tell whether one part of a path, written as code points, is an install folder's name in any letter case.
fn names_the_installed_dir(part: &[u32], installed: &str) -> bool {
    let name: Option<String> = part.iter().map(|point| char::from_u32(*point)).collect();
    name.is_some_and(|name| is_named(&name, installed))
}

/// List every installed tree, in the order main reads them. Takes the rule that normalises a
/// Python package name. Returns the trees.
pub fn every_installed_tree(normalize_python_name: NameNormalizer) -> Vec<Box<dyn InstalledTree>> {
    vec![Box::new(NpmInstalledTree), Box::new(PythonInstalledTree::new(normalize_python_name))]
}
