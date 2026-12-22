//! Makes the copy a command replays in: borrowed objects, the refs, HEAD, operation state and index
//! of its repository, and a working tree holding the bytes the folder holds now.

mod files;
mod index;
mod settings;
mod state;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::command::ReplayedCommand;
use super::holding::{self, NO_HOOKS, REPOSITORY, WORK_TREE};
use super::listings::{IndexEntries, index_entries};
use super::locate::Location;
use super::{output_of, succeeded, text_of};
use crate::calls::{
    CONFIG_HOOKS_PATH_IN_A_COPY, CONFIG_NOT_BARE_IN_A_COPY, CONFIG_NO_PRECOMPOSE_IN_A_COPY, CONFIG_SPARSE_CHECKOUT, CONFIG_WORKTREE_IN_A_COPY, INIT_BARE,
    LS_FILES_ENTRIES_FROM_THE_TOP, REV_PARSE_HEAD_COMMIT_IN_A_COPY,
};
use crate::{Call, Git, Request};

pub use index::tree_of_files;

pub const NOT_MADE: &str = "a place to check the update could not be made";
pub const REFS_NOT_COPIED: &str = "the repository's refs could not be copied";
pub const SPARSE: &str = "a folder that checks out only part of its files cannot be checked";
pub const INDEX_UNREAD: &str = "the folder's index could not be read";
pub const BRANCH_NOT_TEXT: &str = "a branch whose name is not text cannot be checked";
pub const FILES_UNREAD: &str = "the folder's files could not be read";

/// A copy saw owns of a command's repository, and what it held before the command.
#[derive(Debug, Clone)]
pub struct Holding {
    pub into: PathBuf,
    /// The copy's git folder.
    pub bare: PathBuf,
    /// The copy's working tree.
    pub work: PathBuf,
    /// The index the folder's files are read into, which `files_before` was written from.
    pub files_index: PathBuf,
    /// The tree the folder's files make.
    pub files_before: String,
    pub refs: BTreeMap<Vec<u8>, String>,
    /// What the repository's HEAD file held, trimmed.
    pub head: String,
    /// The command's index entries before it ran.
    pub index: IndexEntries,
    /// Each operation state file copied with its bytes, then each state folder present with none.
    pub state: Vec<(String, Option<Vec<u8>>)>,
    /// The commit HEAD named, empty when none.
    pub base: String,
    pub location: Location,
    pub symbolic_refs: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl Holding {
    /// Tell whether the copy holds every operation state file and folder the repository holds.
    pub fn holds_the_operation_state(&self) -> bool {
        self.state.iter().all(|(_, data)| data.is_some())
    }

    /// Give the bytes the copy took of one operation state file, None when it took none.
    pub fn state_of(&self, name: &str) -> Option<&[u8]> {
        self.state.iter().find(|(held, _)| held == name).and_then(|(_, data)| data.as_deref())
    }
}

/// Make the copy a command replays in, its working tree filled when `with_files`, or say why not.
pub fn reproduce(git: &Git, location: &Location, into: &Path, command: &ReplayedCommand, with_files: bool) -> Result<Holding, String> {
    if let Some(refused) = holding::clear(git, into) {
        return Err(refused.into());
    }
    let (bare, work) = (into.join(REPOSITORY), into.join(WORK_TREE));
    let pointer = [b"gitdir: ".as_slice(), bare.as_os_str().as_encoded_bytes(), b"\n"].concat();
    fs::create_dir_all(into).and_then(|_| fs::create_dir(&work)).and_then(|_| fs::write(work.join(".git"), pointer)).map_err(|_| NOT_MADE.to_string())?;
    let shown = bare.to_string_lossy();
    if !succeeded(git, &Request::new(None, INIT_BARE.with(&[&location.object_format, &shown]))) {
        return Err(NOT_MADE.into());
    }
    crate::own(&bare);
    let state = state::borrow_objects_and_state(git, location, &bare).map_err(|_| NOT_MADE.to_string())?;
    let (refs, symbolic) = state::copy_refs(git, location, command, &bare)?;
    let head = super::small_utf8_text(&location.git_dir.join("HEAD")).ok_or(BRANCH_NOT_TEXT)?.trim().to_string();
    if !state::set_head(git, &bare, &head) {
        return Err(NOT_MADE.into());
    }
    let base = text_of(git, &Request::new(Some(&bare), REV_PARSE_HEAD_COMMIT_IN_A_COPY.call()));
    fs::create_dir(into.join(NO_HOOKS)).map_err(|_| NOT_MADE.to_string())?;
    crate::own(&work);
    let (work_text, hooks) = (work.to_string_lossy().into_owned(), into.join(NO_HOOKS).to_string_lossy().into_owned());
    let copy_settings = [CONFIG_NOT_BARE_IN_A_COPY.call(), CONFIG_WORKTREE_IN_A_COPY.with(&[&work_text]), CONFIG_HOOKS_PATH_IN_A_COPY.with(&[&hooks]), CONFIG_NO_PRECOMPOSE_IN_A_COPY.call()];
    if !copy_settings.into_iter().all(|call| succeeded(git, &Request::new(Some(&bare), call))) || !settings::carry_tracking(git, location, command, &bare) {
        return Err(NOT_MADE.into());
    }
    let sparse = in_the_commands_repository(git, location, command, CONFIG_SPARSE_CHECKOUT.call()).unwrap_or_default();
    if String::from_utf8_lossy(&sparse).trim() == "true" {
        return Err(SPARSE.into());
    }
    let entries = index_from_the_top(git, location, command).and_then(|listed| index_entries(&listed)).ok_or(INDEX_UNREAD)?;
    let files_index = bare.join("files.index");
    if with_files && location.work_tree.is_some() {
        files::reproduce_files(git, location, &work, &bare, &files_index, &entries)?;
    }
    if !index::load_index(git, location, &work, &bare, &files_index, &entries) {
        return Err(INDEX_UNREAD.into());
    }
    let before = tree_of_files(git, &work, &files_index, &bare.join("before.index")).ok_or(FILES_UNREAD)?;
    if !location.prefix.as_os_str().is_empty() {
        let place = work.join(&location.prefix);
        fs::create_dir_all(&place).map_err(|_| NOT_MADE.to_string())?;
        crate::own(&place);
    }
    let files_index = bare.join("before.index");
    Ok(Holding { into: into.to_path_buf(), bare, work, files_index, files_before: before, refs, head, index: entries, state, base, location: location.clone(), symbolic_refs: symbolic })
}

/// Run a read-only call in the command's repository, named the way the command names it, None when
/// git could not answer.
pub(super) fn in_the_commands_repository(git: &Git, location: &Location, command: &ReplayedCommand, call: Call) -> Option<Vec<u8>> {
    let variables = command.location_variables();
    let mut request = Request::new(Some(&location.folder), call);
    request.command_location_options = command.location_options();
    request.operator_repository_variables = Some(&variables);
    output_of(git, &request)
}

/// List the index of the command's repository with every path named from the top, from the
/// command's own place below it.
fn index_from_the_top(git: &Git, location: &Location, command: &ReplayedCommand) -> Option<Vec<u8>> {
    let variables = command.location_variables();
    let mut request = Request::new(Some(&location.folder), LS_FILES_ENTRIES_FROM_THE_TOP.call());
    request.command_location_options = command.location_options();
    request.operator_repository_variables = Some(&variables);
    let depth = location.prefix.components().filter(|part| matches!(part, std::path::Component::Normal(_))).count();
    if depth > 0 {
        request.paths = vec![vec![".."; depth].join("/").into_bytes()];
    }
    output_of(git, &request)
}
