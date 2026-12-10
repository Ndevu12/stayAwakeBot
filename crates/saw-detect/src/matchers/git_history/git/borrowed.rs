//! A repository saw owns that reads the scanned repository's objects, where git replays a merge
//! without touching the scanned repository.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::programs::git::{self, Context, Request};
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::characters::is_space;

use crate::lines::split_lines;
use crate::matchers::git_history::git::GitRepo;
use crate::matchers::git_history::git::attributes::{MOST_ATTRIBUTES_BYTES, carried, regular_file};
use crate::matchers::git_history::reads::{AutoMerge, ObjectReads, Replay, ReplayError};
use crate::matchers::git_history::text::decoded_text;
use saw_utils::text_forms::quoted_text;

const MOST_SHALLOW_BYTES: u64 = 64 << 20;

/// A bare repository saw made over the scanned repository's objects, removed when dropped.
pub struct Borrowed<'a> {
    objects: GitRepo<'a>,
    area: PathBuf,
    scratch: &'a Scratch,
}

/// Find where a repository keeps its objects, its working tree (None when bare) and its object
/// format. Takes the repository. Returns them, or why they could not be found.
fn layout(operator: &GitRepo<'_>) -> Result<(PathBuf, Option<PathBuf>, String), String> {
    let common = operator.trimmed(&["rev-parse", "--path-format=absolute", "--git-common-dir"]);
    let objects = Path::new(&common).join("objects");
    if common.is_empty() || common.contains('\n') || !objects.is_dir() {
        return Err(format!("git could not say where {} keeps its objects", operator.repo.display()));
    }
    let inside = operator.trimmed(&["rev-parse", "--is-inside-work-tree"]) == "true";
    let top = if inside { operator.trimmed(&["rev-parse", "--show-toplevel"]) } else { String::new() };
    let format = operator.trimmed(&["rev-parse", "--show-object-format"]);
    let format = if format.is_empty() { "sha1".to_string() } else { format };
    Ok((objects, (!top.is_empty()).then(|| PathBuf::from(top)), format))
}

/// Build the one attributes file equivalent to a repository's. Takes the repository, its working
/// tree and its common git folder. Returns the bytes.
fn carried_attributes(operator: &GitRepo<'_>, worktree: Option<&Path>, common: &Path) -> Vec<u8> {
    let mut tracked = Vec::new();
    if worktree.is_some()
        && let Some(listing) = operator.answer(&["ls-files", "-z"])
    {
        tracked = listing.split('\0').filter(|path| !path.is_empty()).map(String::from).collect();
    }
    let info = regular_file(&common.join("info").join("attributes"), MOST_ATTRIBUTES_BYTES);
    carried(worktree, &tracked, info.as_deref())
}

/// Write a file-system error as Python writes the `OSError` main raises. Takes the error and the
/// path it was about. Returns the text.
fn os_error_text(error: &std::io::Error, path: &Path) -> String {
    let Some(number) = error.raw_os_error() else { return error.to_string() };
    let shown = error.to_string();
    let reason = shown.strip_suffix(&format!(" (os error {number})")).unwrap_or(&shown);
    format!("[Errno {number}] {reason}: {}", quoted_text(&path.display().to_string()))
}

/// Run one file-system step of preparing the bare repository. Takes the path it acts on and the
/// step. Returns nothing, or main's text for the error.
fn step(path: &Path, done: std::io::Result<()>) -> Result<(), String> {
    done.map_err(|error| os_error_text(&error, path))
}

impl<'a> Borrowed<'a> {
    /// Make a bare repository over another's objects, in the run's scratch area. Takes the
    /// repository and the scratch area. Returns it; or, where main raises `BorrowError`, the
    /// warning main prints before it reads each merge against its first parent; or, where main
    /// raises out of the scan (the scratch folder could not be made), why the scan stops.
    pub fn borrow(operator: &GitRepo<'a>, scratch: &'a Scratch) -> Result<Borrowed<'a>, ReplayError> {
        let unavailable = |why: String| ReplayError::Unavailable(format!("saw: the clean merge could not be replayed for {}: {why}", operator.repo.display()));
        let (objects, worktree, format) = layout(operator).map_err(unavailable)?;
        let area = scratch
            .new_dir("a borrowed object store", None)
            .map_err(|error| ReplayError::Failed(format!("a folder for a borrowed object store could not be made: {error}")))?;
        let bare = area.join("repo.git");
        let borrowed = Borrowed { objects: GitRepo::new(&bare, operator.git, operator.pass), area, scratch };
        let shown = bare.display().to_string();
        let format_option = format!("--object-format={format}");
        let request = Request::new(Context::SawOwned, None, &["init", "--bare", "--quiet", &format_option, "--template=", &shown]);
        if !operator.git.run(&request).is_ok_and(|done| done.succeeded()) {
            return Err(unavailable(format!("git could not create a repository at {shown}")));
        }
        git::own(&bare);
        let prepared = (|| -> Result<(), String> {
            let listed = bare.join("objects").join("info");
            step(&listed, fs::create_dir_all(&listed))?;
            let mut alternates = objects.as_os_str().as_encoded_bytes().to_vec();
            alternates.push(b'\n');
            step(&listed.join("alternates"), fs::write(listed.join("alternates"), alternates))?;
            let common = objects.parent().unwrap_or(&objects);
            if let Some(shallow) = regular_file(&common.join("shallow"), MOST_SHALLOW_BYTES) {
                step(&bare.join("shallow"), fs::write(bare.join("shallow"), shallow))?;
            }
            let attributes = carried_attributes(operator, worktree.as_deref(), common);
            let info = bare.join("info");
            step(&info, fs::create_dir_all(&info))?;
            step(&info.join("attributes"), fs::write(info.join("attributes"), attributes))
        })();
        prepared.map_err(|error| unavailable(format!("could not prepare {shown}: {error}")))?;
        Ok(borrowed)
    }
}

impl Replay for Borrowed<'_> {
    fn objects(&self) -> &dyn ObjectReads {
        &self.objects
    }

    fn merge_tree(&self, first: &str, second: &str) -> Option<AutoMerge> {
        let done = self.objects.finished(Context::SawOwned, &["merge-tree", "--write-tree", "--name-only", first, second], None)?;
        if !matches!(done.code, Some(0 | 1)) {
            return None;
        }
        let text = decoded_text(&done.stdout);
        let lines = split_lines(&text);
        let tree = lines.first().map(|line| line.trim_matches(is_space)).unwrap_or_default();
        if !matches!(tree.len(), 40 | 64) || !tree.chars().all(|ch| ch.is_ascii_digit() || ('a'..='f').contains(&ch)) {
            return None;
        }
        let mut conflicted = BTreeSet::new();
        for line in lines.iter().skip(1) {
            let path = line.trim_matches(is_space);
            if path.is_empty() {
                break;
            }
            conflicted.insert(path.to_string());
        }
        Some(AutoMerge { tree: tree.to_string(), conflicted })
    }
}

impl Drop for Borrowed<'_> {
    fn drop(&mut self) {
        git::disown(&self.objects.repo);
        self.scratch.release_path(&self.area);
    }
}
