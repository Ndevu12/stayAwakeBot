//! A partial clone saw owns of the scanned repository, where git replays a merge without touching
//! the scanned repository.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use saw_utils::characters::is_space;
use saw_utils::program_text::{decoded_text, split_lines};
use saw_utils::text_forms::quoted_text;

use crate::attributes::{MOST_ATTRIBUTES_BYTES, carried, regular_file};
use crate::history::GitRepo;
use crate::history::merge_prefetch::{blobs_read_for, lacking};
use crate::history::scanned_remote::{partial_clone_settings, remote_settings};
use crate::merge::first_chars;
use crate::history::reads::{AutoMerge, ObjectReads, Replay, ReplayError};
use crate::calls::{FETCH_SCANNED, FETCH_SCANNED_BLOBS, FETCH_SCANNED_EVERY_OBJECT, INIT_BARE, LS_REMOTE_SCANNED, LS_FILES, MERGE_TREE, REV_PARSE_COMMON_DIR, REV_PARSE_IN_WORK_TREE, REV_PARSE_OBJECT_FORMAT, REV_PARSE_TOP_LEVEL};
use crate::{self as git, Call, Request};
use saw_platform::sandbox::scratch::Scratch;

const MOST_SHALLOW_BYTES: u64 = 64 << 20;

/// A bare clone saw made of the scanned repository, removed when dropped: whole, or partial when a
/// whole one could not be fetched.
pub struct Borrowed<'a> {
    objects: GitRepo<'a>,
    area: PathBuf,
    scratch: &'a Scratch,
    partial: bool,
    scanned: String,
}

/// Find where a repository keeps its objects, its working tree (None when bare) and its object
/// format. Takes the repository. Returns them, or why they could not be found.
fn layout(operator: &GitRepo<'_>) -> Result<(PathBuf, Option<PathBuf>, String), String> {
    let common = operator.trimmed(REV_PARSE_COMMON_DIR.call());
    let objects = Path::new(&common).join("objects");
    if common.is_empty() || common.contains('\n') || !objects.is_dir() {
        return Err(format!("git could not say where {} keeps its objects", operator.repo.display()));
    }
    let inside = operator.trimmed(REV_PARSE_IN_WORK_TREE.call()) == "true";
    let top = if inside { operator.trimmed(REV_PARSE_TOP_LEVEL.call()) } else { String::new() };
    let format = operator.trimmed(REV_PARSE_OBJECT_FORMAT.call());
    let format = if format.is_empty() { "sha1".to_string() } else { format };
    Ok((objects, (!top.is_empty()).then(|| PathBuf::from(top)), format))
}

/// Build the one attributes file equivalent to a repository's. Takes the repository, its working
/// tree and its common git folder. Returns the bytes.
fn carried_attributes(operator: &GitRepo<'_>, worktree: Option<&Path>, common: &Path) -> Vec<u8> {
    let mut tracked = Vec::new();
    if worktree.is_some()
        && let Some(listing) = operator.answer(LS_FILES.call())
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

/// Remove the packs a failed fetch left half written in a pack folder.
fn remove_partial_packs(packs: &Path) {
    for entry in fs::read_dir(packs).into_iter().flatten().flatten() {
        if entry.file_name().as_encoded_bytes().starts_with(b"tmp_") {
            let _ = fs::remove_file(entry.path());
        }
    }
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
        let scanned = operator.repo.display().to_string();
        let mut borrowed = Borrowed { objects: GitRepo::new(&bare, operator.git, operator.pass), area, scratch, partial: false, scanned };
        let shown = bare.display().to_string();
        let request = Request::new(None, INIT_BARE.with(&[&format, &shown]));
        if !operator.git.run(&request).is_ok_and(|done| done.succeeded()) {
            return Err(unavailable(format!("git could not create a repository at {shown}")));
        }
        git::own(&bare);
        let prepared = (|| -> Result<(), String> {
            let common = objects.parent().unwrap_or(&objects);
            let git = operator.git.program.as_deref().ok_or("no git was found")?;
            let remote = remote_settings(common, git, &operator.git.folders.empty_hooks).ok_or("its remote could not be written")?;
            let settings = bare.join("config");
            step(&settings, OpenOptions::new().append(true).open(&settings).and_then(|mut file| file.write_all(&remote)))?;
            if let Some(shallow) = regular_file(&common.join("shallow"), MOST_SHALLOW_BYTES) {
                step(&bare.join("shallow"), fs::write(bare.join("shallow"), shallow))?;
            }
            let attributes = carried_attributes(operator, worktree.as_deref(), common);
            let info = bare.join("info");
            step(&info, fs::create_dir_all(&info))?;
            step(&info.join("attributes"), fs::write(info.join("attributes"), attributes))
        })();
        prepared.map_err(|error| unavailable(format!("could not prepare {shown}: {error}")))?;
        if borrowed.reaches_scanned(FETCH_SCANNED_EVERY_OBJECT.call(), None) {
            return Ok(borrowed);
        }
        remove_partial_packs(&bare.join("objects").join("pack"));
        let settings = bare.join("config");
        step(&settings, OpenOptions::new().append(true).open(&settings).and_then(|mut file| file.write_all(&partial_clone_settings())))
            .map_err(|error| unavailable(format!("could not prepare {shown}: {error}")))?;
        borrowed.partial = true;
        borrowed.objects.fetches_missing_objects = true;
        // A failed fetch leaves each object to arrive when a read asks for it, while the scanned repository answers.
        if !borrowed.reaches_scanned(FETCH_SCANNED.call(), None) && !borrowed.reaches_scanned(LS_REMOTE_SCANNED.call(), None) {
            return Err(unavailable(format!("git could not fetch from it into {shown}")));
        }
        Ok(borrowed)
    }

    /// Make one call that reaches the scanned repository outside the scan's pass, where a time-out is a failed call.
    fn reaches_scanned(&self, call: Call, fed: Option<Vec<u8>>) -> bool {
        GitRepo::new(&self.objects.repo, self.objects.git, None).finished(call, Vec::new(), fed).is_some_and(|done| done.succeeded())
    }
}

impl Replay for Borrowed<'_> {
    fn objects(&self) -> &dyn ObjectReads {
        &self.objects
    }

    fn fetch_for_reading(&self, merge: &str, parents: &[String], tree: &str) {
        if !self.partial {
            return;
        }
        let wanted = blobs_read_for(&self.objects, merge, parents, tree);
        if wanted.is_empty() {
            return;
        }
        let missing = lacking(&GitRepo::new(&self.objects.repo, self.objects.git, None), &wanted);
        if !missing.is_empty() {
            self.reaches_scanned(FETCH_SCANNED_BLOBS.call(), Some(missing.iter().flat_map(|oid| format!("{oid}\n").into_bytes()).collect()));
        }
    }

    fn unreplayed_warning(&self, merge: &str) -> Option<String> {
        self.partial.then(|| format!("saw: the clean merge could not be replayed for {}: git could not replay merge {}", self.scanned, first_chars(merge, 12)))
    }

    fn merge_tree(&self, first: &str, second: &str) -> Option<AutoMerge> {
        let done = self.objects.finished(MERGE_TREE.with(&[first, second]), Vec::new(), None)?;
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
