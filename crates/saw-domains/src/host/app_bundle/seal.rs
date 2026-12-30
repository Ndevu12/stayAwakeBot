//! Reads the code seal of each installed application that holds JavaScript, on macOS: the files its
//! publisher signed, and which of them changed after.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use saw_platform::programs::{Asker, Finished};

use super::findings::{changed_seal, unread_seals};
use crate::host::models::HygieneIssue;

/// The system's own code-signing tool, by its full path.
const CODESIGN: &str = "/usr/bin/codesign";
/// How many folders down an application bundle is looked for.
const BUNDLE_DEPTH: usize = 4;
/// Where a bundle keeps the JavaScript it loads, unpacked or packed.
const JAVASCRIPT_HOMES: [&str; 2] = ["Contents/Resources/app", "Contents/Resources/app.asar"];
/// What the code-signing tool says before each file that differs from the seal.
const CHANGE_LEADS: [(&str, SealedChange); 3] =
    [("file added: ", SealedChange::Added), ("file modified: ", SealedChange::Modified), ("file missing: ", SealedChange::Missing)];
/// What the code-signing tool says after a code object's path when its signed code changed.
const CODE_CHANGES: [&str; 2] = [": invalid signature (code or signature have been modified)", ": main executable failed strict validation"];
/// What the code-signing tool says before the nested code object it was verifying.
const NESTED_LEAD: &str = "In subcomponent: ";
/// What the code-signing tool says of a bundle that carries no signature.
const NOT_SIGNED: &str = "code object is not signed at all";

/// How a file differs from its bundle's seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedChange {
    Added,
    Modified,
    Missing,
}

/// What an application's code seal says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seal {
    /// Every sealed file is as its publisher signed it.
    Intact,
    /// Files that differ from the seal, each with how.
    Changed(Vec<(SealedChange, PathBuf)>),
    /// The application carries no signature.
    Unsigned,
    /// The tool gave no answer about the files, with the first line it wrote.
    Unread(String),
}

impl Seal {
    /// Read what the code-signing tool wrote, to either stream, when it verified a bundle.
    pub fn from_verification(done: &Finished) -> Seal {
        if done.succeeded() {
            return Seal::Intact;
        }
        let written = [&done.stderr, &done.stdout].map(|bytes| String::from_utf8_lossy(bytes).into_owned());
        let lines = || written.iter().flat_map(|text| text.lines());
        let mut changes: Vec<(SealedChange, PathBuf)> = lines().filter_map(change_named).collect();
        if changes.is_empty() {
            if let Some(code) = lines().find_map(changed_code) {
                let nested = lines().find_map(|line| line.strip_prefix(NESTED_LEAD));
                changes.push((SealedChange::Modified, PathBuf::from(nested.unwrap_or(code))));
            }
        }
        if !changes.is_empty() {
            Seal::Changed(changes)
        } else if lines().any(|line| line.contains(NOT_SIGNED)) {
            Seal::Unsigned
        } else {
            Seal::Unread(lines().next().unwrap_or_default().to_string())
        }
    }
}

fn change_named(line: &str) -> Option<(SealedChange, PathBuf)> {
    CHANGE_LEADS.into_iter().find_map(|(lead, change)| line.strip_prefix(lead).map(|path| (change, PathBuf::from(path))))
}

fn changed_code(line: &str) -> Option<&str> {
    CODE_CHANGES.into_iter().find_map(|said| line.strip_suffix(said))
}

/// The application bundles holding JavaScript a search found, and the folders it could not list.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct BundleSearch {
    pub found: Vec<PathBuf>,
    pub unlistable: Vec<PathBuf>,
}

/// Find each application bundle that holds JavaScript, up to four folders below each folder given.
pub fn bundles_holding_javascript(folders: &[PathBuf]) -> BundleSearch {
    let mut search = BundleSearch::default();
    for folder in folders {
        bundles_below(folder, BUNDLE_DEPTH, &mut search);
    }
    search
}

fn bundles_below(folder: &Path, depth: usize, search: &mut BundleSearch) {
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return,
        Err(_) => return search.unlistable.push(folder.to_path_buf()),
    };
    let (mut below, mut listed_whole) = (Vec::new(), true);
    for entry in entries {
        match entry {
            Ok(entry) if entry.file_type().is_ok_and(|kind| kind.is_dir()) => below.push(entry.path()),
            Ok(_) => {}
            Err(_) => listed_whole = false,
        }
    }
    if !listed_whole {
        search.unlistable.push(folder.to_path_buf());
    }
    below.sort();
    for path in below {
        let is_a_bundle = path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("app"));
        if is_a_bundle && JAVASCRIPT_HOMES.iter().any(|home| path.join(home).exists()) {
            search.found.push(path);
        } else if depth > 1 {
            bundles_below(&path, depth - 1, search);
        }
    }
}

/// Report each application holding JavaScript whose signed files changed after its publisher signed
/// them, then the applications whose seal gave no answer.
pub fn check_app_seals(folders: &[PathBuf], programs: &dyn Asker) -> Vec<HygieneIssue> {
    let mut issues = Vec::new();
    let mut unread = Vec::new();
    let search = bundles_holding_javascript(folders);
    for bundle in search.found {
        let argv = [CODESIGN.to_string(), "--verify".to_string(), "--deep".to_string(), "-v".to_string(), bundle.to_string_lossy().into_owned()];
        match programs.ask(&argv).map(|done| Seal::from_verification(&done)) {
            Some(Seal::Changed(changes)) => issues.push(changed_seal(&bundle, &changes)),
            Some(Seal::Intact | Seal::Unsigned) => {}
            Some(Seal::Unread(_)) | None => unread.push(bundle),
        }
    }
    issues.extend(unread_seals(&unread, &search.unlistable));
    issues
}
