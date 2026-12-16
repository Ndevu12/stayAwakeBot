//! Reads the lockfiles of the project an install outside the scanned folder belongs to, and
//! nothing else of that project.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use saw_platform::files::{Follow, open_regular, path_of_text, path_text};
use saw_platform::sandbox::paths::real_path;
use saw_platform::system_paths::PurePath;
use saw_utils::encodings::surrogate_text::{SurrogateText, joined};

use crate::dependencies::installed::ScanPlace;
use crate::matchers::git_exec_surface::GitExecView;
use crate::matchers::git_history::{HistoryNote, HistoryView};
use crate::matchers::symlink::Links;
use crate::matchers::Target;

/// The lockfile names main reads in the project a linked install belongs to.
pub const OWNER_LOCKFILES: [&str; 4] = ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"];

/// The lockfiles of the project a linked install belongs to.
pub(super) struct LockRoot {
    root: PathBuf,
    /// Each lockfile's path relative to the project, written with `/`, as listed and with every byte
    /// of its folders' names kept, and where it is on disk.
    files: Vec<(String, SurrogateText, PathBuf)>,
}

impl LockRoot {
    /// Find the lockfiles of the project an install belongs to, in the folder it sits in and each
    /// folder above it up to the project. Takes the project, the folder of it the install sits in
    /// and the lockfile names to look for. Returns them, from the install's folder upward.
    pub(super) fn of(owner: &Path, folder: &SurrogateText, lockfile_names: &[String]) -> LockRoot {
        let top = folder.as_str() == Some(".") || folder.as_str() == Some("");
        let start = if top { owner.to_path_buf() } else { path_of_text(folder).map_or_else(|| owner.to_path_buf(), |folder| owner.join(folder)) };
        let real_owner = PurePath::new(&path_text(&real_path(owner)).code_points());
        let mut files = Vec::new();
        for directory in directories_up_to(&start, owner) {
            let real = PurePath::new(&path_text(&real_path(&directory)).code_points());
            let Some(relative) = real.relative_to(&real_owner) else { continue };
            let prefix = SurrogateText::from_code_points(relative.posix_text());
            let top = prefix.view().is(".") || prefix.view().is_empty();
            for name in lockfile_names {
                let path = directory.join(name);
                if is_link(&path) || !fs::metadata(&path).is_ok_and(|found| found.is_file()) {
                    continue;
                }
                let exact = if top { SurrogateText::Text(name.clone()) } else { joined([prefix.view(), name.into()], "/") };
                files.push((exact.with_surrogates_replaced(), exact, path));
            }
        }
        LockRoot { root: owner.to_path_buf(), files }
    }

    /// Find a lockfile on disk. Takes its path relative to the project. Returns where it is.
    fn place_of(&self, path: &str) -> PathBuf {
        self.files.iter().find(|(listed, _, _)| listed == path).map_or_else(|| self.root.join(path), |(_, _, place)| place.clone())
    }
}

fn is_link(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink())
}

/// List a folder and each folder above it up to a stop. Takes the start and the stop. Returns them
/// from the start upward, ending at the top of the file system when the stop is not reached.
fn directories_up_to(start: &Path, stop: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut here = start.to_path_buf();
    loop {
        found.push(here.clone());
        if here == stop {
            return found;
        }
        match here.parent() {
            Some(parent) if parent != here => here = parent.to_path_buf(),
            _ => return found,
        }
    }
}

impl Target for LockRoot {
    fn files(&self) -> Vec<String> {
        self.files.iter().map(|(path, _, _)| path.clone()).collect()
    }

    fn exact_path(&self, path: &str) -> SurrogateText {
        self.files.iter().find(|(listed, _, _)| listed == path).map_or_else(|| SurrogateText::Text(path.to_string()), |(_, exact, _)| exact.clone())
    }

    fn read_text(&self, path: &str) -> Option<String> {
        self.read_bytes(path, None).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }

    fn source_windows(&self, _path: &str) -> Vec<(u64, String)> {
        Vec::new()
    }

    fn source_windows_named(&self, _path: &SurrogateText) -> Vec<(u64, String)> {
        Vec::new()
    }

    fn read_bytes(&self, path: &str, limit: Option<usize>) -> Option<Vec<u8>> {
        let place = self.place_of(path);
        if is_link(&place) {
            return None;
        }
        let (mut file, _) = open_regular(&place, Follow::NoLinks, None).ok()?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).ok()?;
        bytes.truncate(limit.unwrap_or(bytes.len()));
        Some(bytes)
    }

    fn scan_build_outputs(&self) -> bool {
        false
    }

    fn links(&self) -> Links {
        Links::RootUnresolved
    }

    fn git_exec_surface(&self) -> Option<GitExecView<'_>> {
        None
    }

    fn record_unread(&self, _why: String) {}

    fn git_history(&self) -> Option<HistoryView<'_>> {
        None
    }

    fn record_history_note(&self, _note: HistoryNote) {}

    fn installed_place(&self) -> Option<&ScanPlace> {
        None
    }

    fn deep_scan(&self) -> bool {
        false
    }

    fn dependency_advisories(&self) -> bool {
        false
    }

    fn external_audit(&self) -> bool {
        false
    }

    fn names_one_file(&self) -> bool {
        false
    }

    fn root_folder(&self) -> Option<&Path> {
        None
    }

    fn record_coverage_note(&self, _note: String) {}
}
