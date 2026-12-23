//! The files a sparse checkout leaves out of a folder, and the marks git's index keeps on files.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use saw_platform::files::{passes_through_a_link, path_of_bytes};
use saw_platform::os_text::os_text;
use saw_utils::encodings::surrogate_escape::encoded;

use super::conversion::{EXECUTABLE, SYMLINK, is_executable};
use super::listings::{Listing, entries, recorded_stats};
use crate::Git;
use crate::calls::{CONFIG_SPARSE_CHECKOUT, LS_FILES_STAGE, LS_FILES_STAGE_DEBUG, SPARSE_CHECKOUT_WANTED};
use crate::history::object_hash::names_blob;
use crate::repository_queries::RepositoryQueries;

/// The bit git's index sets for a file it leaves out of the folder.
const SKIP_WORKTREE: u32 = 0x4000_0000;
/// The bit git's index sets for a file it was only told of, with no content yet.
const INTENT_TO_ADD: u32 = 0x2000_0000;
/// The bit git's index sets for a file it takes as unchanged without looking.
const ASSUME_UNCHANGED: u32 = 0x8000;

/// The files left out of a folder, each with the mode and object git's index holds for it.
pub type LeftOut = BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>)>;

/// List the tracked files git left out of a folder, None when git could not say.
pub fn left_out(git: &Git, worktree: &Path) -> Option<LeftOut> {
    let queries = RepositoryQueries::new(git, None, worktree);
    let recorded = recorded_stats(&queries.output(LS_FILES_STAGE_DEBUG.call(), Vec::new(), Vec::new())?);
    if !recorded.values().any(is_marked) {
        return Some(LeftOut::new());
    }
    let indexed = entries(&queries.output(LS_FILES_STAGE.call(), Vec::new(), Vec::new())?, Listing::Index)?;
    let found = indexed.into_iter().filter(|(path, (_, _, stage))| stage == b"0" && recorded.get(path).is_some_and(|fields| is_left_out(worktree, path, fields)));
    Some(found.map(|(path, (mode, object, _))| (path, (mode, object))).collect())
}

/// List the files a sparse checkout leaves out of a folder, none where the checkout is not sparse: any other marked file is
/// missing only because someone took it away. A git older than 2.41 cannot say which files the checkout wants, and every one counts as left out.
pub fn left_out_by_a_sparse_checkout(git: &Git, worktree: &Path) -> LeftOut {
    let queries = RepositoryQueries::new(git, None, worktree);
    if queries.text(CONFIG_SPARSE_CHECKOUT.call()).trim() != "true" {
        return LeftOut::new();
    }
    let mut found = left_out(git, worktree).unwrap_or_default();
    let asked: Vec<u8> = found.keys().flat_map(|path| [path.as_slice(), b"\0"].concat()).collect();
    let wanted = if asked.is_empty() { None } else { queries.output(SPARSE_CHECKOUT_WANTED.call(), Vec::new(), asked) };
    for path in wanted.iter().flat_map(|wanted| wanted.split(|byte| *byte == 0)) {
        found.remove(path);
    }
    found
}

/// The files git's index marks: those it leaves out of the folder, on disk or not, and those it takes as unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Marks {
    pub left_out: BTreeSet<Vec<u8>>,
    pub assumed_unchanged: BTreeSet<Vec<u8>>,
}

impl Marks {
    /// Give the marks on the paths `chosen` names.
    pub fn on(&self, chosen: &dyn Fn(&[u8]) -> bool) -> Marks {
        let of = |paths: &BTreeSet<Vec<u8>>| paths.iter().filter(|path| chosen(path)).cloned().collect();
        Marks { left_out: of(&self.left_out), assumed_unchanged: of(&self.assumed_unchanged) }
    }

    /// Add the marks of another.
    pub fn and(mut self, other: &Marks) -> Marks {
        self.left_out.extend(other.left_out.iter().cloned());
        self.assumed_unchanged.extend(other.assumed_unchanged.iter().cloned());
        self
    }
}

/// List the marks git's index keeps on files, None when git could not say.
pub fn marks(git: &Git, worktree: &Path) -> Option<Marks> {
    let recorded = recorded_stats(&RepositoryQueries::new(git, None, worktree).output(LS_FILES_STAGE_DEBUG.call(), Vec::new(), Vec::new())?);
    let marked = |wanted: &dyn Fn(&BTreeMap<String, String>) -> bool| recorded.iter().filter(|(_, fields)| wanted(fields)).map(|(path, _)| path.clone()).collect();
    Some(Marks { left_out: marked(&is_marked), assumed_unchanged: marked(&|fields| flags(fields) & ASSUME_UNCHANGED != 0) })
}

/// Tell whether git left a file out of a folder, from the fields its index records for the file.
pub(super) fn is_left_out(worktree: &Path, path: &[u8], recorded: &BTreeMap<String, String>) -> bool {
    is_marked(recorded) && nothing_at(worktree, path)
}

/// Tell whether git's index marks a file as left out.
fn is_marked(recorded: &BTreeMap<String, String>) -> bool {
    flags(recorded) & (SKIP_WORKTREE | INTENT_TO_ADD) == SKIP_WORKTREE
}

/// Read the bits git's index sets for a file.
fn flags(recorded: &BTreeMap<String, String>) -> u32 {
    recorded.get("flags").and_then(|flags| u32::from_str_radix(flags, 16).ok()).unwrap_or_default()
}

/// Tell whether the file at a path is byte for byte the one an index entry of this mode and object names. No when unsure.
pub(super) fn holds_exactly(worktree: &Path, path: &[u8], mode: &[u8], object: &[u8]) -> bool {
    let (Some(relative), Ok(object)) = (path_of_bytes(path), std::str::from_utf8(object)) else { return false };
    let file = worktree.join(&relative);
    if passes_through_a_link(worktree, &relative) {
        return false;
    }
    let Ok(found) = fs::symlink_metadata(&file) else { return false };
    let held = match mode {
        SYMLINK if found.file_type().is_symlink() => fs::read_link(&file).ok().and_then(|target| encoded(&os_text(target.as_os_str()))),
        SYMLINK => None,
        _ if found.is_file() && (cfg!(not(unix)) || is_executable(&found) == (mode == EXECUTABLE)) => fs::read(&file).ok(),
        _ => None,
    };
    held.is_some_and(|bytes| names_blob(object, &bytes))
}

/// Tell whether a folder has nothing at a path, and only folders on the way to it.
pub(super) fn nothing_at(worktree: &Path, path: &[u8]) -> bool {
    let Some(relative) = path_of_bytes(path) else { return false };
    let missing = |at: &Path| fs::symlink_metadata(at).is_err_and(|error| error.kind() == ErrorKind::NotFound);
    let on_the_way = relative.ancestors().skip(1).filter(|folder| !folder.as_os_str().is_empty()).map(|folder| worktree.join(folder));
    missing(&worktree.join(&relative)) && on_the_way.into_iter().all(|folder| missing(&folder) || fs::symlink_metadata(&folder).is_ok_and(|found| found.is_dir()))
}
