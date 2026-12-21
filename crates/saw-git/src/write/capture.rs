//! Captures the commits a history rewrite orphans in a git bundle, written and read back in a bare
//! repository saw owns that borrows the repository's objects.

use std::path::{Path, PathBuf};

use saw_platform::sandbox::scratch::Scratch;
use saw_utils::program_text::decoded_text;

use crate::calls::{BUNDLE_CREATE_IN_A_COPY, BUNDLE_VERIFY_IN_A_COPY, REV_LIST_COUNT_BETWEEN, REV_LIST_OBJECT_COUNT_BETWEEN, REV_PARSE_IN_GIT_DIR, UPDATE_REFS_IN_A_COPY};
use crate::governed::{fed, text_of};
use crate::history::{Borrowed, GitRepo};
use crate::{Git, Request};

/// The prefix of the refs that name each orphaned tip in the borrowing repository.
pub const CAPTURE_REF_PREFIX: &str = "refs/saw-capture/";

/// What a capture established: the bundle's path, whether git read it back, what it holds, and
/// why it failed, empty for a capture to gate on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleResult {
    pub path: Option<PathBuf>,
    pub verified: bool,
    pub commits: u64,
    pub objects: u64,
    pub reason: String,
}

impl BundleResult {
    /// Tell whether the evidence is in hand, an empty capture included.
    pub fn ok(&self) -> bool {
        self.reason.is_empty()
    }
}

/// Bundle every object that moving each `(old_tip, new_tip)` makes unreachable into `destination`,
/// then read the written file back. Every failure is given back, never raised.
pub fn capture_bundle(git: &Git, scratch: &Scratch, repo: &Path, orphaned: &[(String, String)], destination: &Path) -> BundleResult {
    let pairs: Vec<(&str, &str)> = orphaned.iter().map(|(old, new)| (old.trim(), new.trim())).collect();
    let failed = |commits: u64, objects: u64, reason: String| BundleResult { commits, objects, reason, ..BundleResult::default() };
    if pairs.is_empty() {
        return BundleResult::default();
    }
    let incomplete: Vec<&str> = pairs.iter().filter(|(old, new)| old.is_empty() || new.is_empty()).map(|(old, _)| if old.is_empty() { "?" } else { old }).collect();
    if !incomplete.is_empty() {
        return failed(0, 0, format!("every orphaned pair needs both tips; a missing new tip would capture a whole history ({})", incomplete.join(", ")));
    }
    let old_tips = unique(pairs.iter().map(|(old, _)| *old));
    let new_tips = unique(pairs.iter().map(|(_, new)| *new));
    let range = |included: &[String]| -> Vec<u8> {
        included.iter().map(|tip| format!("{tip}\n")).chain(new_tips.iter().map(|tip| format!("^{tip}\n"))).collect::<String>().into_bytes()
    };
    let count = |call| text_of(git, &fed(repo, call, range(&old_tips))).parse::<u64>().ok();
    let Some(commits) = count(REV_LIST_COUNT_BETWEEN.call()) else { return failed(0, 0, "the orphaned range could not be listed".to_string()) };
    if commits == 0 {
        return BundleResult::default();
    }
    let objects = count(REV_LIST_OBJECT_COUNT_BETWEEN.call()).unwrap_or(0);
    if text_of(git, &Request::new(Some(repo), REV_PARSE_IN_GIT_DIR.call())).is_empty() {
        return failed(commits, objects, format!("{} is not a git repository", repo.display()));
    }
    if let Some(parent) = destination.parent()
        && let Err(error) = std::fs::create_dir_all(parent)
    {
        return failed(commits, objects, format!("the capture destination could not be created: {error}"));
    }
    let (written, failure) = write_bundle(git, scratch, repo, &old_tips, &range, destination);
    BundleResult { path: written.then(|| destination.to_path_buf()), verified: failure.is_empty(), commits, objects, reason: failure }
}

/// Write the bundle from a bare repository borrowing `repo`'s objects, with a ref there for each
/// old tip, and read it back there. Gives whether a file was left to inspect and why it failed, if it did.
fn write_bundle(git: &Git, scratch: &Scratch, repo: &Path, old_tips: &[String], range: &dyn Fn(&[String]) -> Vec<u8>, destination: &Path) -> (bool, String) {
    let operator = GitRepo::new(repo, git, None);
    let Some(borrowed) = Borrowed::borrow(&operator, scratch, None, None).ok().filter(Borrowed::lend_in_place) else {
        return (false, "the captured objects could not be reached".to_string());
    };
    let stage = borrowed.repository();
    let mut capture_refs = Vec::new();
    for tip in old_tips {
        let name = format!("{CAPTURE_REF_PREFIX}{tip}");
        let naming = fed(stage, UPDATE_REFS_IN_A_COPY.call(), format!("create {name} {tip}\n").into_bytes());
        if !git.run(&naming).is_ok_and(|done| done.succeeded()) {
            return (false, format!("the orphaned tip {} could not be named for capture", &tip[..tip.len().min(12)]));
        }
        capture_refs.push(name);
    }
    let path = destination.as_os_str().as_encoded_bytes();
    let Ok(created) = git.run(&fed(stage, BUNDLE_CREATE_IN_A_COPY.with_bytes(&[path]), range(&capture_refs))) else {
        return (false, "git bundle create could not run".to_string());
    };
    if !created.succeeded() {
        return (false, format!("the capture could not be written: {}", said(&created.stderr, &created.stdout)));
    }
    match git.run(&Request::new(Some(stage), BUNDLE_VERIFY_IN_A_COPY.with_bytes(&[path]))) {
        Err(_) => (true, "git bundle verify could not run".to_string()),
        Ok(checked) if !checked.succeeded() => (true, format!("the copy of your work could not be confirmed: {}", said(&checked.stderr, &checked.stdout))),
        Ok(_) => (true, String::new()),
    }
}

/// Give what git printed on its error output, else on its standard output, trimmed.
fn said(stderr: &[u8], stdout: &[u8]) -> String {
    let printed = if stderr.is_empty() { stdout } else { stderr };
    decoded_text(printed).trim().to_string()
}

/// Keep each value once, in its first place.
fn unique<'v>(values: impl Iterator<Item = &'v str>) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for value in values {
        if !kept.iter().any(|held| held == value) {
            kept.push(value.to_string());
        }
    }
    kept
}
