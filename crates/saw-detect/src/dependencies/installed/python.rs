//! Reads Python's installed trees: each `site-packages` folder inside the scanned folder, and the
//! `.dist-info` and `.egg-info` folders each installed package leaves in it.

use std::collections::HashSet;
use std::fs::{self, DirEntry};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use saw_platform::files::{Follow, open_regular, path_text};
use saw_platform::sandbox::paths::real_path;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::metadata::headers;
use super::{InstalledError, InstalledPackage, InstalledTree, MAX_TREE_DEPTH, ScanPlace, TamperedFile};

/// The rule that normalises a Python package name, as main's lockfile reader writes it.
pub type NameNormalizer = Box<dyn Fn(&str) -> String + Send + Sync>;

/// How a RECORD file is opened for reading: a reader of its bytes, or None when it is not a regular
/// file or cannot be opened.
pub type RecordOpener = Box<dyn Fn(&Path) -> Option<Box<dyn Read>> + Send + Sync>;

const SITE_PACKAGES: &str = "site-packages";

/// Python's installed trees.
pub struct PythonInstalledTree {
    normalize_name: NameNormalizer,
    pub(super) largest_file_hashed: u64,
    pub(super) bytes_hashed_at_most: u64,
    pub(super) open_record: RecordOpener,
}

impl PythonInstalledTree {
    /// Build the tree reader with main's hashing limits. Takes the rule that normalises a package
    /// name. Returns it.
    pub fn new(normalize_name: NameNormalizer) -> PythonInstalledTree {
        PythonInstalledTree { normalize_name, largest_file_hashed: 4_000_000, bytes_hashed_at_most: 500_000_000, open_record: Box::new(open_regular_file) }
    }

    /// Set the hashing limits of the integrity check. Takes the largest file hashed and the most
    /// bytes hashed in one scan. Returns the reader.
    pub fn with_hash_limits(mut self, largest_file_hashed: u64, bytes_hashed_at_most: u64) -> PythonInstalledTree {
        self.largest_file_hashed = largest_file_hashed;
        self.bytes_hashed_at_most = bytes_hashed_at_most;
        self
    }

    /// Open RECORD files another way, as a test does to make a read fail partway. Takes the opener.
    /// Returns the reader.
    pub fn with_record_opener(mut self, open_record: RecordOpener) -> PythonInstalledTree {
        self.open_record = open_record;
        self
    }

    /// List the `site-packages` folders inside the scanned folder, each real folder once, walking
    /// the folder only the first time it is asked. Takes the scanned folder. Returns them.
    pub(super) fn site_packages<'a>(&self, place: &'a ScanPlace) -> &'a [PathBuf] {
        place.site_packages.get_or_init(|| {
            let mut found = Vec::new();
            find_site_packages(&place.scan_root, 0, &place.exclude_dirs, &mut found);
            let mut seen = HashSet::new();
            found.into_iter().filter(|folder| seen.insert(real_path(folder))).collect()
        })
    }

    /// Read the name and version an installed package's metadata states. Takes the METADATA or
    /// PKG-INFO file and the scanned folder. Returns the package, or None when the file is not a
    /// regular file, cannot be read, or names no package, or the error main lets through for a file
    /// outside the scanned folder.
    pub(super) fn read_metadata(&self, path: &Path, place: &ScanPlace) -> Result<Option<InstalledPackage>, InstalledError> {
        let Ok((file, _)) = open_regular(path, Follow::Links, None) else { return Ok(None) };
        let Ok((Some(name), version)) = headers(&mut BufReader::new(file)) else { return Ok(None) };
        if name.is_empty() {
            return Ok(None);
        }
        let relative = place.relative_text(path).ok_or_else(|| InstalledError::NotUnderRoot { path: path_text(path) })?;
        Ok(Some(InstalledPackage {
            ecosystem: "pypi",
            name: SurrogateText::Text((self.normalize_name)(&name)),
            version: version.filter(|version| !version.is_empty()).map(SurrogateText::Text),
            path: relative,
            hooks: None,
            entries: Vec::new(),
        }))
    }

    fn read_dist_infos(&self, folder: &Path, place: &ScanPlace) -> Result<Vec<InstalledPackage>, InstalledError> {
        let mut packages = Vec::new();
        for entry in sorted_entries(folder).unwrap_or_default() {
            if !is_folder_itself(&entry)? {
                continue;
            }
            let name = entry.file_name();
            let metadata = if name.as_encoded_bytes().ends_with(b".dist-info") {
                "METADATA"
            } else if name.as_encoded_bytes().ends_with(b".egg-info") {
                "PKG-INFO"
            } else {
                continue;
            };
            packages.extend(self.read_metadata(&entry.path().join(metadata), place)?);
        }
        Ok(packages)
    }
}

/// Open a regular file for reading, following a link at its name. Takes the path. Returns a reader of
/// its bytes, or None when it is not a regular file or cannot be opened.
fn open_regular_file(path: &Path) -> Option<Box<dyn Read>> {
    open_regular(path, Follow::Links, None).ok().map(|(file, _)| Box::new(file) as Box<dyn Read>)
}

/// List a folder's entries sorted by name as Python sorts text. Takes the folder. Returns them, or
/// the error that stopped the listing.
pub(super) fn sorted_entries(folder: &Path) -> std::io::Result<Vec<DirEntry>> {
    let mut entries = fs::read_dir(folder)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_cached_key(|entry| path_text(Path::new(&entry.file_name())).code_points());
    Ok(entries)
}

/// Tell whether a folder entry is itself a folder, not a link to one. Takes the entry. Returns the
/// answer, false for an entry gone since it was listed, or the error main lets through.
pub(super) fn is_folder_itself(entry: &DirEntry) -> Result<bool, InstalledError> {
    match entry.file_type() {
        Ok(kind) => Ok(kind.is_dir()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(InstalledError::EntryKind { path: entry.path(), error }),
    }
}

/// Walk a folder for `site-packages` folders, top down, as main's `os.walk` does. Takes the
/// folder, its depth below the scan's folder, the folder names left out and the list to add each
/// one found to; never enters a found folder, a link, `.git` or a folder too deep.
fn find_site_packages(folder: &Path, depth: usize, exclude: &std::collections::BTreeSet<String>, found: &mut Vec<PathBuf>) {
    if depth >= MAX_TREE_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(folder).and_then(|entries| entries.collect::<std::io::Result<Vec<_>>>()) else { return };
    let mut kept = Vec::new();
    for entry in entries {
        let path = entry.path();
        if !fs::metadata(&path).is_ok_and(|found| found.is_dir()) {
            continue;
        }
        let name = entry.file_name();
        if name == ".git" || name.to_str().is_some_and(|name| exclude.contains(name)) {
            continue;
        }
        if fs::symlink_metadata(&path).is_ok_and(|found| found.file_type().is_symlink()) {
            continue;
        }
        if name == SITE_PACKAGES {
            found.push(path);
            continue;
        }
        kept.push(path);
    }
    for path in kept {
        find_site_packages(&path, depth + 1, exclude, found);
    }
}

impl InstalledTree for PythonInstalledTree {
    fn ecosystem(&self) -> &'static str {
        "pypi"
    }

    fn ghost_reconcilable(&self) -> bool {
        false
    }

    fn read(&self, place: &ScanPlace) -> Result<Vec<InstalledPackage>, InstalledError> {
        let mut packages = Vec::new();
        for folder in self.site_packages(place) {
            packages.extend(self.read_dist_infos(folder, place)?);
        }
        Ok(packages)
    }

    fn tampered(&self, place: &ScanPlace) -> Result<Vec<TamperedFile>, InstalledError> {
        super::record::tampered(self, place)
    }
}
