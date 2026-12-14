//! Tells whether a place lies inside a git repository: a work tree, a git directory or a bare
//! repository, found by the `.git` entries and git directories around it and by asking git.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::{Context, Git, GitError, Pass, Request};
use saw_platform::sandbox::paths::real_path;

/// The variable that lets git's search for a repository cross filesystems.
pub const ACROSS_FILESYSTEMS: &str = "GIT_DISCOVERY_ACROSS_FILESYSTEM";
/// The variable that names the languages git's messages are translated to.
pub const MESSAGE_LANGUAGE: &str = "LANGUAGE";
/// What git is asked from the place.
pub const ASKED: &[&str] = &["rev-parse", "--is-inside-work-tree", "--is-inside-git-dir", "--is-bare-repository"];

const BARE_QUESTION: &[&str] = &["rev-parse", "--is-bare-repository"];
const NOT_A_REPOSITORY: &[u8] = b"not a git repository (or any of the parent directories)";

/// Where a place lies relative to every git repository.
#[derive(Debug)]
pub enum Placement {
    Outside,
    /// Inside a work tree, a git directory or a bare repository.
    Inside,
    /// Counted as inside: git gave no answer, for this reason.
    Unanswered(GitError),
}

impl Placement {
    /// Tell whether the place counts as inside a repository. Returns the answer.
    pub fn is_inside(&self) -> bool {
        !matches!(self, Placement::Outside)
    }
}

/// Tell whether git finds a place inside a work tree, a git directory or a bare repository, asked
/// from the place or, when it does not exist yet, its nearest existing folder. Takes the git handle,
/// the pass the question is asked within or none, and the place. Returns the answer, yes when git
/// cannot answer.
pub fn lies_inside_a_repository(git: &Git, pass: Option<&Pass>, path: &Path) -> bool {
    placement_of(git, pass, path).is_inside()
}

/// Find where a place lies, as `lies_inside_a_repository` decides it. Takes the git handle, the pass
/// the question is asked within or none, and the place. Returns the placement, with why git gave
/// no answer.
pub fn placement_of(git: &Git, pass: Option<&Pass>, path: &Path) -> Placement {
    let Some(real) = resolved_place(path) else { return Placement::Inside };
    let place = nearest_existing_folder(&real);
    if place.ancestors().any(marks_a_repository) {
        return Placement::Inside;
    }
    let environment = asking_from_anywhere(&git.inherited);
    let question = repository_question(&place, &environment);
    let answer = match pass {
        Some(pass) => git.run_in(pass, &question),
        None => git.run(&question),
    };
    match answer {
        Ok(done) if !done.succeeded() && holds(&done.stderr, NOT_A_REPOSITORY) => Placement::Outside,
        Ok(done) if done.succeeded() => Placement::Inside,
        Ok(done) => Placement::Unanswered(GitError::Failed(done)),
        Err(error) => Placement::Unanswered(error),
    }
}

/// Resolve a place as `real_path` does, refusing where Python's `realpath` raises. Takes the place.
/// Returns it resolved, or none for a relative place while the current folder cannot be found and
/// for a place Windows may open somewhere other than where it resolves.
pub fn resolved_place(path: &Path) -> Option<PathBuf> {
    if windows_may_open_another_place(path) {
        return None;
    }
    (path.is_absolute() || std::env::current_dir().is_ok()).then(|| real_path(path))
}

/// Tell whether Windows may open a place other than the one it resolves to: a place written in its
/// NT form, starting `\??\`, a place it cannot make absolute, a place outside the verbatim form with
/// a folder name ending in a space or a dot, a place in the verbatim form holding a `.` or `..`
/// part, or a place whose existing part passes through a link.
/// Takes the path. Returns the answer.
#[cfg(windows)]
fn windows_may_open_another_place(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Component;
    if path.as_os_str().encode_wide().take(4).eq(r"\??\".encode_utf16()) {
        return true;
    }
    let Ok(absolute) = std::path::absolute(path) else { return true };
    let verbatim = matches!(absolute.components().next(), Some(Component::Prefix(prefix)) if prefix.kind().is_verbatim());
    let trimmed_by_windows = |name: &std::ffi::OsStr| name.encode_wide().last().is_some_and(|unit| unit == u16::from(b' ') || unit == u16::from(b'.'));
    let trimmed = !verbatim && absolute.components().any(|part| matches!(part, Component::Normal(name) if trimmed_by_windows(name)));
    let dotted = verbatim && absolute.components().any(|part| matches!(part, Component::CurDir | Component::ParentDir));
    trimmed || dotted || passes_through_a_link(&absolute)
}

/// Tell whether a Windows place passes through a link: a symbolic link, a junction or a mounted
/// folder, at any part that exists. Takes the absolute path. Returns the answer, yes when a part
/// cannot be looked at.
#[cfg(windows)]
fn passes_through_a_link(absolute: &Path) -> bool {
    let mut place = PathBuf::new();
    for part in absolute.components() {
        place.push(part.as_os_str());
        if !matches!(part, std::path::Component::Normal(_)) {
            continue;
        }
        match std::fs::symlink_metadata(&place) {
            Ok(found) if found.file_type().is_symlink() => return true,
            Ok(_) => {}
            Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return false,
            Err(_) => return true,
        }
    }
    false
}

/// Tell whether Windows may open a place other than the one a Unix path resolves to. Takes the
/// path. Returns no.
#[cfg(unix)]
fn windows_may_open_another_place(_path: &Path) -> bool {
    false
}

/// Find the nearest folder that exists, starting at a place and going up. Takes the place. Returns
/// the place itself when it is a folder, else the nearest folder above it, else the topmost part.
pub fn nearest_existing_folder(path: &Path) -> PathBuf {
    let mut place = path.to_path_buf();
    while !place.is_dir() {
        match place.parent() {
            Some(parent) => place = parent.to_path_buf(),
            None => break,
        }
    }
    place
}

/// Tell whether a folder holds a `.git` entry of any kind or is itself a git directory, its own
/// objects and refs or a linked work tree's `commondir` beside its HEAD. Takes the folder. Returns
/// the answer, yes when an entry cannot be looked at.
pub fn marks_a_repository(folder: &Path) -> bool {
    if may_exist(&folder.join(".git")) {
        return true;
    }
    may_exist(&folder.join("HEAD"))
        && (may_exist(&folder.join("commondir")) || ["objects", "refs"].iter().all(|name| may_exist(&folder.join(name))))
}

fn may_exist(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) => !matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory),
    }
}

/// Build the environment git is asked in: the inherited one with git's messages untranslated and
/// its search for a repository crossing filesystems. Takes the inherited environment. Returns it.
pub fn asking_from_anywhere(inherited: &BTreeMap<OsString, OsString>) -> BTreeMap<OsString, OsString> {
    let mut environment: BTreeMap<OsString, OsString> =
        inherited.iter().filter(|(key, _)| key.as_os_str() != MESSAGE_LANGUAGE).map(|(k, v)| (k.clone(), v.clone())).collect();
    environment.insert("LC_ALL".into(), "C".into());
    environment.insert(ACROSS_FILESYSTEMS.into(), true_unlike_the_inherited(inherited, ACROSS_FILESYSTEMS).into());
    environment
}

/// Spell a true value for a git variable other than the way it was inherited. Takes the inherited
/// environment and the variable's name. Returns the value.
fn true_unlike_the_inherited(inherited: &BTreeMap<OsString, OsString>, name: &str) -> &'static str {
    if inherited.get(OsStr::new(name)).is_some_and(|value| value == "1") { "true" } else { "1" }
}

/// Build the request that asks git, from a place, whether it lies inside a repository. Takes the
/// place and the environment to ask in. Returns the request.
pub fn repository_question<'a>(place: &'a Path, environment: &'a BTreeMap<OsString, OsString>) -> Request<'a> {
    let mut request = Request::new(Context::Untrusted, Some(place), ASKED);
    request.env = Some(environment);
    request
}

fn holds(text: &[u8], phrase: &[u8]) -> bool {
    text.windows(phrase.len()).any(|window| window == phrase)
}

/// Ask git whether a folder is a bare repository. Takes the git, the pass or none, and the folder.
/// Returns its answer, None for none.
pub fn is_bare_repository(git: &Git, pass: Option<&Pass>, folder: &Path) -> Option<bool> {
    let request = Request::new(Context::Untrusted, Some(folder), BARE_QUESTION);
    let asked = match pass {
        Some(pass) => git.run_in(pass, &request),
        None => git.run(&request),
    };
    let done = asked.ok()?;
    done.succeeded().then(|| String::from_utf8_lossy(&done.stdout).trim() == "true")
}
