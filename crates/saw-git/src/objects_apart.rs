//! Gives a call that reads a repository's index a folder of saw's own for the objects git makes to
//! answer it.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use saw_platform::deadline::Deadline;
use saw_platform::env::Environment;
use saw_platform::programs::RunError;
use saw_platform::sandbox::scratch::{make_unique_folder, remove_tree, temp_folder};

use saw_platform::programs::Finished;

use crate::calls::REV_PARSE_OBJECTS_FOLDER;
use crate::{Folders, GitError, Request, run_until};

const OBJECT_FOLDER_VARIABLE: &str = "GIT_OBJECT_DIRECTORY";
const ALTERNATES_VARIABLE: &str = "GIT_ALTERNATE_OBJECT_DIRECTORIES";
#[cfg(unix)]
const ALTERNATES_SEPARATOR: &str = ":";
#[cfg(not(unix))]
const ALTERNATES_SEPARATOR: &str = ";";

/// The folder git writes a call's new objects to, and the repository's object folder it reads beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectFolders<'a> {
    pub own: &'a Path,
    pub repository: &'a Path,
}

/// One call's own object folder, and the repository's object folder git reads beside it. The
/// folder is removed when this is dropped.
#[derive(Debug)]
pub(crate) struct ObjectsApart {
    folder: PathBuf,
    repository_objects: PathBuf,
}

/// A call's own object folder, or git's answer when it could not open the repository to name its objects.
pub(crate) enum Prepared {
    Apart(ObjectsApart),
    Unopened(Finished),
}

impl ObjectsApart {
    /// Ask git where a request's repository keeps its objects, and make a new folder for the call's own.
    pub(crate) fn for_request(request: &Request, git: Option<&Path>, folders: &Folders, inherited: &BTreeMap<OsString, OsString>, deadline: Deadline) -> Result<Prepared, GitError> {
        let mut asking = Request::new(request.repo, REV_PARSE_OBJECTS_FOLDER.call());
        asking.git_dir = request.git_dir;
        asking.in_its_working_tree = request.in_its_working_tree;
        asking.env = request.env;
        asking.operator_repository_variables = request.operator_repository_variables;
        asking.command_location_options = request.command_location_options.clone();
        asking.timeout = request.timeout;
        let answered = run_until(&asking, git, folders, inherited, deadline)?;
        if !answered.succeeded() {
            return Ok(Prepared::Unopened(answered));
        }
        let repository_objects = PathBuf::from(os_text(trimmed_line(&answered.stdout)));
        if !repository_objects.is_dir() {
            return Err(GitError::Refused(format!("git named {} as the repository's object folder, which is not a folder", repository_objects.display())));
        }
        let base = temp_folder(&Environment::from_os_variables(inherited.clone()));
        let folder = make_unique_folder(&base, "saw-objects-").map_err(|error| GitError::NotRun(RunError::NotStarted(error)))?;
        Ok(Prepared::Apart(ObjectsApart { folder, repository_objects }))
    }

    /// Name the call's own object folder and the repository's.
    pub(crate) fn folders(&self) -> ObjectFolders<'_> {
        ObjectFolders { own: &self.folder, repository: &self.repository_objects }
    }
}

impl ObjectFolders<'_> {
    /// Point a call's environment at its own object folder, with the repository's objects and any alternates it already names read beside it.
    pub(crate) fn add_to(self, env: &mut BTreeMap<OsString, OsString>) {
        let mut alternates = alternate_entry(self.repository);
        if let Some(named) = env.get(OsStr::new(ALTERNATES_VARIABLE)).filter(|named| !named.is_empty()) {
            alternates.push(ALTERNATES_SEPARATOR);
            alternates.push(named);
        }
        env.insert(OBJECT_FOLDER_VARIABLE.into(), self.own.as_os_str().to_os_string());
        env.insert(ALTERNATES_VARIABLE.into(), alternates);
    }
}

impl Drop for ObjectsApart {
    fn drop(&mut self) {
        remove_tree(&self.folder);
    }
}

/// Give the first line of git's answer without its line end.
fn trimmed_line(answer: &[u8]) -> &[u8] {
    let line = answer.split(|byte| *byte == b'\n').next().unwrap_or_default();
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// Write one entry of git's alternates list, C-quoted for a path that holds the separator or starts with a quote.
fn alternate_entry(path: &Path) -> OsString {
    let bytes = path.as_os_str().as_encoded_bytes();
    if !bytes.contains(&ALTERNATES_SEPARATOR.as_bytes()[0]) && bytes.first() != Some(&b'"') {
        return path.as_os_str().to_os_string();
    }
    let mut quoted = String::from("\"");
    for byte in bytes {
        match byte {
            b'"' => quoted.push_str("\\\""),
            b'\\' => quoted.push_str("\\\\"),
            0x20..=0x7e => quoted.push(char::from(*byte)),
            _ => quoted.push_str(&format!("\\{byte:03o}")),
        }
    }
    quoted.push('"');
    quoted.into()
}

#[cfg(unix)]
fn os_text(bytes: &[u8]) -> OsString {
    std::os::unix::ffi::OsStringExt::from_vec(bytes.to_vec())
}

#[cfg(not(unix))]
fn os_text(bytes: &[u8]) -> OsString {
    String::from_utf8_lossy(bytes).into_owned().into()
}
