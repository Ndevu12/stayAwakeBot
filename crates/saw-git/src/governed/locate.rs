//! Finds the repository an operator's command acts on, the way git finds it, and whether a result
//! may be written there.

use std::path::{Path, PathBuf};

use saw_platform::os_text::os_string_of_text;
use saw_platform::sandbox::paths::real_path;
use saw_utils::encodings::surrogate_escape::decoded;

use super::command::ReplayedCommand;
use crate::calls::{
    REV_PARSE_INDEX_AND_OBJECTS_OF_A_COMMAND, REV_PARSE_REPOSITORY_ALONE_OF_A_COMMAND, REV_PARSE_TOP_AND_GIT_DIR, REV_PARSE_TOP_THEN_REPOSITORY_OF_A_COMMAND,
};
use crate::{Call, Git, Request};

pub const NOT_READ: &str = "the folder is not in a git repository saw can read";
pub const OBJECT_FOLDERS_UNREAD: &str = "the object directories the command names cannot be read";
const ALTERNATES_VARIABLE: &str = "GIT_ALTERNATE_OBJECT_DIRECTORIES";
const LIST_SEPARATOR: char = if cfg!(windows) { ';' } else { ':' };

/// Where a command's repository is, and whether saw may write a result there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    /// Where the command runs.
    pub folder: PathBuf,
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
    /// The working tree git gives the command, None when it gives none.
    pub work_tree: Option<PathBuf>,
    pub index_file: PathBuf,
    pub objects: PathBuf,
    /// The further object folders the command names.
    pub alternates: Vec<PathBuf>,
    /// The command's place in the working tree, empty at its top.
    pub prefix: PathBuf,
    pub object_format: String,
    /// The working tree when it is the top of the repository git finds there by itself.
    pub folder_repository: Option<PathBuf>,
    /// Whether the command acts on the repository git finds in its working tree by itself, with
    /// that repository's own objects, git folder and index.
    pub writable: bool,
}

impl Location {
    /// Tell whether git gives the command a working tree.
    pub fn has_a_working_tree(&self) -> bool {
        self.work_tree.is_some()
    }
}

/// Find the repository a command acts on, or say why git cannot find one.
pub fn locate(git: &Git, folder: &Path, command: &ReplayedCommand) -> Result<Location, String> {
    let variables = command.location_variables();
    let answer = |call: Call| -> Option<Vec<Vec<u8>>> {
        let mut request = Request::new(Some(folder), call);
        request.command_location_options = command.asking();
        request.operator_repository_variables = Some(&variables);
        let done = git.run(&request).ok().filter(|done| done.succeeded())?;
        Some(lines_of(&done.stdout))
    };
    let both = answer(REV_PARSE_TOP_THEN_REPOSITORY_OF_A_COMMAND.call());
    let (placed, found) = match both {
        Some(lines) if lines.len() == 6 => (Some(lines[..2].to_vec()), Some(lines[2..].to_vec())),
        _ => (None, answer(REV_PARSE_REPOSITORY_ALONE_OF_A_COMMAND.call())),
    };
    let Some([git_dir, common_dir, inside, object_format]) = found.and_then(|found| <[Vec<u8>; 4]>::try_from(found).ok()) else {
        return Err(NOT_READ.into());
    };
    let (inside, object_format) = (String::from_utf8_lossy(&inside).into_owned(), String::from_utf8_lossy(&object_format).into_owned());
    let top = placed.as_ref().map(|placed| placed[0].clone()).unwrap_or_default();
    let prefix = placed.as_ref().filter(|_| inside == "true").map(|placed| placed[1].clone()).unwrap_or_default();
    if inside == "true" && top.is_empty() {
        return Err(NOT_READ.into());
    }
    let Some([index_file, objects]) = answer(REV_PARSE_INDEX_AND_OBJECTS_OF_A_COMMAND.call()).and_then(|found| <[Vec<u8>; 2]>::try_from(found).ok()) else {
        return Err(NOT_READ.into());
    };
    let alternates: Vec<PathBuf> = command.location(ALTERNATES_VARIABLE).unwrap_or_default().split(LIST_SEPARATOR).filter(|entry| !entry.is_empty()).map(PathBuf::from).collect();
    if alternates.iter().any(|entry| !entry.is_absolute()) {
        return Err(OBJECT_FOLDERS_UNREAD.into());
    }
    let places: Option<Vec<PathBuf>> = [&top, &git_dir, &common_dir, &index_file, &objects, &prefix].into_iter().map(|line| place(line)).collect();
    let Some([top, git_dir, common_dir, index_file, objects, prefix]) = places.and_then(|places| <[PathBuf; 6]>::try_from(places).ok()) else {
        return Err(NOT_READ.into());
    };
    let work_tree = (!top.as_os_str().is_empty()).then_some(top);
    let (folder_repository, own_git_dir) = own_repository(git, work_tree.as_deref());
    let writable = folder_repository.is_some() && alternates.is_empty() && same(&objects, &common_dir.join("objects")) && is_default(own_git_dir.as_deref(), &git_dir, &index_file);
    let object_format = if object_format.is_empty() { "sha1".to_string() } else { object_format };
    Ok(Location { folder: folder.to_path_buf(), git_dir, common_dir, work_tree, index_file, objects, alternates, prefix, object_format, folder_repository, writable })
}

/// Split what git wrote into its lines, each without its line ending.
pub(crate) fn lines_of(written: &[u8]) -> Vec<Vec<u8>> {
    let mut lines: Vec<Vec<u8>> = written.split(|byte| *byte == b'\n').map(|line| line.strip_suffix(b"\r").unwrap_or(line).to_vec()).collect();
    if written.is_empty() || written.ends_with(b"\n") {
        lines.pop();
    }
    lines
}

/// Read the path a line git wrote names, byte for byte.
pub(crate) fn place(written: &[u8]) -> Option<PathBuf> {
    os_string_of_text(&decoded(written)).map(PathBuf::from)
}

/// Give the working tree when it is the top of the repository git finds there by itself, with the
/// git folder git finds there, None when it finds none.
fn own_repository(git: &Git, work_tree: Option<&Path>) -> (Option<PathBuf>, Option<PathBuf>) {
    let Some(work_tree) = work_tree else { return (None, None) };
    let found = git.run(&Request::new(Some(work_tree), REV_PARSE_TOP_AND_GIT_DIR.call())).ok().filter(|done| done.succeeded()).map(|done| done.stdout).unwrap_or_default();
    let lines = lines_of(&found);
    let (top, git_dir) = if lines.len() == 2 { (lines[0].trim_ascii(), lines[1].trim_ascii()) } else { (&[][..], &[][..]) };
    let top = place(top).filter(|top| !top.as_os_str().is_empty());
    let own = top.filter(|top| same(top, work_tree)).map(|_| work_tree.to_path_buf());
    (own, place(git_dir).filter(|git_dir| !git_dir.as_os_str().is_empty()))
}

/// Tell whether a git folder and index are the ones git finds for a repository by itself.
fn is_default(found: Option<&Path>, git_dir: &Path, index_file: &Path) -> bool {
    found.is_some_and(|found| same(found, git_dir) && same(index_file, &found.join("index")))
}

/// Tell whether two paths name the same place once links are resolved.
pub(crate) fn same(one: &Path, other: &Path) -> bool {
    real_path(one) == real_path(other)
}
