//! A repository saw owns where git replays a merge, holding a copy of the scanned repository's
//! objects or reading them in place.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::program_text::decoded_text;
use saw_utils::text_forms::quoted_text;

use crate::attributes::{MOST_ATTRIBUTES_BYTES, carried, regular_file};
use crate::history::GitRepo;
use crate::history::copied_store::{CopyFailure, CopyLimits, copy_every_object};
use crate::history::shared_copies::SharedCopies;
use crate::history::reads::{AutoMerge, ConflictVersions, GITLINK_MODE, ObjectReads, Replay, ReplayError};
use saw_utils::encodings::surrogate_text::SurrogateText;
use crate::calls::{INIT_BARE, LS_FILES, MERGE_TREE, REV_PARSE_COMMON_DIR, REV_PARSE_IN_WORK_TREE, REV_PARSE_OBJECT_FORMAT, REV_PARSE_TOP_LEVEL};
use crate::{self as git, Request};
use saw_platform::sandbox::scratch::Scratch;

const MOST_SHALLOW_BYTES: u64 = 64 << 20;

/// Where a replay repository's objects come from, settled at the first merge it replays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Store {
    /// Not settled yet.
    Unsettled,
    /// A copy of every object the scanned repository stores.
    Copied,
    /// The scanned repository's own object files, named as its alternates.
    InPlace,
    /// No objects to replay a merge with.
    Unavailable,
}

/// A bare repository saw made for the scanned repository's objects, removed when dropped.
pub struct Borrowed<'a> {
    objects: GitRepo<'a>,
    scanned: GitRepo<'a>,
    scanned_objects: PathBuf,
    format: String,
    copy_limits: Option<CopyLimits>,
    copies: Option<&'a SharedCopies<'a>>,
    area: PathBuf,
    scratch: &'a Scratch,
    store: Cell<Store>,
    notices: RefCell<Vec<String>>,
    collision_attacks: RefCell<Vec<String>>,
}

/// Find where a repository keeps its objects, its working tree (None when bare) and its object
/// format. Takes the repository. Returns them, or why they could not be found.
pub(crate) fn layout(operator: &GitRepo<'_>) -> Result<(PathBuf, Option<PathBuf>, String), String> {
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
pub(crate) fn carried_attributes(operator: &GitRepo<'_>, worktree: Option<&Path>, common: &Path) -> Vec<u8> {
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

impl<'a> Borrowed<'a> {
    /// Give the folder of the bare repository saw made.
    pub(crate) fn path(&self) -> &Path {
        &self.objects.repo
    }

    /// Name the lent repository's object files as this repository's alternates, telling whether
    /// they could be named.
    pub(crate) fn lend_in_place(&self) -> bool {
        let listed = self.objects.repo.join("objects").join("info").join("alternates");
        let mut alternates = self.scanned_objects.as_os_str().as_encoded_bytes().to_vec();
        alternates.push(b'\n');
        let lent = step(&listed, fs::write(&listed, alternates)).is_ok();
        self.store.set(if lent { Store::InPlace } else { Store::Unavailable });
        lent
    }

    /// Make a bare repository over another's objects in the run's scratch area, over the scan's shared copy when one is given.
    pub fn borrow(operator: &GitRepo<'a>, scratch: &'a Scratch, copy_limits: Option<CopyLimits>, copies: Option<&'a SharedCopies<'a>>) -> Result<Borrowed<'a>, ReplayError> {
        let unavailable = |why: String| ReplayError::Unavailable(format!("saw: the clean merge could not be replayed for {}: {why}", operator.repo.display()));
        let (objects, worktree, format) = layout(operator).map_err(unavailable)?;
        let area = scratch
            .new_dir_off_memory("a borrowed object store", &[&operator.repo, &objects])
            .map_err(|error| ReplayError::Failed(format!("a folder for a borrowed object store could not be made: {error}")))?;
        let bare = area.join("repo.git");
        let borrowed = Borrowed {
            objects: GitRepo::new(&bare, operator.git, operator.pass),
            scanned: GitRepo::new(&operator.repo, operator.git, operator.pass),
            scanned_objects: objects.clone(),
            format: format.clone(),
            copy_limits,
            copies,
            area,
            scratch,
            store: Cell::new(Store::Unsettled),
            notices: RefCell::new(Vec::new()),
            collision_attacks: RefCell::new(Vec::new()),
        };
        let shown = bare.display().to_string();
        let request = Request::new(None, INIT_BARE.with(&[&format, &shown]));
        if !operator.git.run(&request).is_ok_and(|done| done.succeeded()) {
            return Err(unavailable(format!("git could not create a repository at {shown}")));
        }
        git::own(&bare);
        let prepared = (|| -> Result<(), String> {
            let listed = bare.join("objects").join("info");
            step(&listed, fs::create_dir_all(&listed))?;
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

impl Borrowed<'_> {
    /// Settle where the objects come from: a copy of them, else the scanned repository's own files.
    fn settled(&self) -> Store {
        if self.store.get() == Store::Unsettled {
            let copied = match self.copies {
                Some(copies) => copies.objects_of(&self.scanned, &self.scanned_objects, &self.format, self.copy_limits).and_then(|objects| self.read_from(&objects)),
                None => copy_every_object(&self.scanned, &self.scanned_objects, &self.objects, &self.format, self.copy_limits, self.scratch.storage()),
            };
            let store = match copied {
                Ok(()) => Store::Copied,
                Err(failure) => {
                    self.collision_attacks.borrow_mut().extend(failure.collision_attack);
                    self.read_in_place(&failure.why)
                }
            };
            self.store.set(store);
        }
        self.store.get()
    }

    /// Name the scan's shared copy of the objects as this repository's alternates, or say why it could not.
    fn read_from(&self, copied: &Path) -> Result<(), CopyFailure> {
        let listed = self.objects.repo.join("objects").join("info").join("alternates");
        let mut alternates = copied.as_os_str().as_encoded_bytes().to_vec();
        alternates.push(b'\n');
        step(&listed, fs::write(&listed, alternates)).map_err(|why| CopyFailure { why, collision_attack: None })
    }

    /// Name the scanned repository's object files as this repository's alternates and leave a notice.
    fn read_in_place(&self, why: &str) -> Store {
        let shown = self.scanned.repo.display();
        let listed = self.objects.repo.join("objects").join("info").join("alternates");
        let mut alternates = self.scanned_objects.as_os_str().as_encoded_bytes().to_vec();
        alternates.push(b'\n');
        match step(&listed, fs::write(&listed, alternates)) {
            Ok(()) => {
                self.notice(format!("saw: the objects of {shown} could not be copied ({why}), so the merges were replayed by borrowing them in place"));
                Store::InPlace
            }
            Err(error) => {
                self.notice(format!("saw: the clean merge could not be replayed for {shown}: could not prepare {}: {error}", self.objects.repo.display()));
                Store::Unavailable
            }
        }
    }

    /// Replay a merge the copy could not replay over the scanned repository's own object files, kept with a notice if that replays it.
    fn retried_in_place(&self, first: &str, second: &str) -> Option<AutoMerge> {
        let listed = self.objects.repo.join("objects").join("info").join("alternates");
        let before = fs::read(&listed).ok();
        let mut alternates = self.scanned_objects.as_os_str().as_encoded_bytes().to_vec();
        alternates.push(b'\n');
        if let Err(error) = step(&listed, fs::write(&listed, alternates)) {
            self.notice(format!("saw: the clean merge could not be replayed for {}: could not prepare {}: {error}", self.scanned.repo.display(), self.objects.repo.display()));
            self.store.set(Store::Unavailable);
            return None;
        }
        if let Some(merged) = self.replayed(first, second) {
            self.notice(format!("saw: the objects of {} could not be copied (the copy could not replay {first} and {second}), so the merges were replayed by borrowing them in place", self.scanned.repo.display()));
            self.store.set(Store::InPlace);
            return Some(merged);
        }
        let _ = match before {
            Some(before) => fs::write(&listed, before),
            None => fs::remove_file(&listed),
        };
        None
    }

    /// Leave a notice for the scan to print.
    fn notice(&self, text: String) {
        self.notices.borrow_mut().push(text);
    }

    /// Replay one merge with git, None when git gives no merge.
    fn replayed(&self, first: &str, second: &str) -> Option<AutoMerge> {
        let done = self.objects.finished(MERGE_TREE.with(&[first, second]), Vec::new(), None)?;
        if !matches!(done.code, Some(0 | 1)) {
            return None;
        }
        let mut fields = done.stdout.split(|byte| *byte == 0);
        let tree = decoded_text(fields.next().unwrap_or_default());
        if !matches!(tree.len(), 40 | 64) || !tree.chars().all(|ch| ch.is_ascii_digit() || ('a'..='f').contains(&ch)) {
            return None;
        }
        let mut conflicted: BTreeMap<SurrogateText, ConflictVersions> = BTreeMap::new();
        for staged in fields.take_while(|field| !field.is_empty()) {
            let at = staged.iter().position(|byte| *byte == b'\t')?;
            let words: Vec<String> = decoded_text(&staged[..at]).split(' ').map(String::from).collect();
            let [mode, oid, stage] = &words[..] else { return None };
            let versions = conflicted.entry(decoded(&staged[at + 1..])).or_default();
            if mode == GITLINK_MODE {
                continue;
            }
            match stage.as_str() {
                "1" => versions.base = Some(oid.clone()),
                "2" => versions.ours = Some(oid.clone()),
                "3" => versions.theirs = Some(oid.clone()),
                _ => return None,
            }
        }
        Some(AutoMerge { tree, conflicted })
    }
}

impl Replay for Borrowed<'_> {
    fn objects(&self) -> &dyn ObjectReads {
        &self.objects
    }

    fn merge_tree(&self, first: &str, second: &str) -> Option<AutoMerge> {
        match self.settled() {
            Store::Unsettled | Store::Unavailable => None,
            Store::InPlace => self.replayed(first, second),
            Store::Copied => {
                if let Some(merged) = self.replayed(first, second) {
                    return Some(merged);
                }
                self.retried_in_place(first, second)
            }
        }
    }

    fn notices(&self) -> Vec<String> {
        self.notices.take()
    }

    fn collision_attacks(&self) -> Vec<String> {
        self.collision_attacks.borrow().clone()
    }
}

impl Drop for Borrowed<'_> {
    fn drop(&mut self) {
        git::disown(&self.objects.repo);
        self.scratch.release_path(&self.area);
    }
}
