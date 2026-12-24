//! Asks git read-only questions about the repository a checkout belongs to.

use std::path::{Path, PathBuf};

use saw_platform::programs::Finished;

use crate::blob_ids::blob_ids;
use crate::calls::{LOG_HEAD_MOVES, REV_PARSE_ABSOLUTE_GIT_DIR, REV_PARSE_IS_SHALLOW};
use crate::governed::locate::place;
use crate::{Call, Git, Pass, Request};

/// How git's own record of HEAD starts for a clone.
const MOVED_BY_A_CLONE: &[u8] = b"clone: ";

/// The git a checkout's reading asks, and the repository it asks about.
pub struct RepositoryQueries<'a> {
    git: &'a Git,
    pass: Option<&'a Pass>,
    repo: &'a Path,
    revision: Option<&'a str>,
    git_dir: Option<&'a Path>,
}

impl<'a> RepositoryQueries<'a> {
    /// Build the queries. Takes the git to ask, the pass or none, and the repository. Returns them.
    pub fn new(git: &'a Git, pass: Option<&'a Pass>, repo: &'a Path) -> RepositoryQueries<'a> {
        RepositoryQueries { git, pass, repo, revision: None, git_dir: None }
    }

    /// Ask the repository kept in a git folder about this working tree, whatever repository or tree git finds from the folder itself.
    pub fn kept_in(self, git_dir: &'a Path) -> RepositoryQueries<'a> {
        RepositoryQueries { git_dir: Some(git_dir), ..self }
    }

    /// Ask about the repository at a revision a copy of its files holds, in place of HEAD and its
    /// checkout.
    pub fn at_revision(self, revision: &'a str) -> RepositoryQueries<'a> {
        RepositoryQueries { revision: Some(revision), ..self }
    }

    /// Name the revision a copy of the repository's files holds, None for the repository's own checkout.
    pub fn revision(&self) -> Option<&'a str> {
        self.revision
    }

    /// Name the revision the queries read: the copy's, else HEAD.
    pub(crate) fn read_at(&self) -> &'a str {
        self.revision.unwrap_or("HEAD")
    }

    /// Read the output of a call that succeeded, given paths byte for byte and fed some bytes.
    pub(crate) fn output(&self, call: Call, paths: Vec<Vec<u8>>, fed: Vec<u8>) -> Option<Vec<u8>> {
        let mut request = Request::new(Some(self.repo), call);
        request.paths = paths;
        request.stdin = Some(fed);
        request.git_dir = self.git_dir;
        request.in_its_working_tree = self.git_dir.is_some();
        let finished = match self.pass {
            Some(pass) => self.git.run_in(pass, &request),
            None => self.git.run(&request),
        };
        finished.ok().filter(Finished::succeeded).map(|done| done.stdout)
    }

    /// Read the text of a call, empty when it did not succeed.
    pub(crate) fn text(&self, call: Call) -> String {
        self.output(call, Vec::new(), Vec::new()).map(|output| String::from_utf8_lossy(&output).into_owned()).unwrap_or_default()
    }

    /// Name the blob git would store for each piece of content. Takes the contents. Returns their
    /// object ids in order, or None for a question git could not answer.
    pub fn blob_ids(&self, contents: &[&[u8]]) -> Option<Vec<String>> {
        blob_ids(self.git, self.pass, self.repo, contents)
    }
}

/// Find the git folder of the repository git finds from a folder, None when it finds none.
pub fn git_folder_found(queries: &RepositoryQueries<'_>) -> Option<PathBuf> {
    let named = queries.output(REV_PARSE_ABSOLUTE_GIT_DIR.call(), Vec::new(), Vec::new())?;
    place(named.trim_ascii_end()).filter(|git_dir| !git_dir.as_os_str().is_empty())
}

/// Tell whether a repository holds only part of its history, yes when git could not say.
pub fn is_shallow(queries: &RepositoryQueries<'_>) -> bool {
    queries.text(REV_PARSE_IS_SHALLOW.call()).trim() != "false"
}

/// Tell whether HEAD moved at most once after the clone, yes when git keeps no record of its moves.
pub fn is_fresh_from_a_clone(queries: &RepositoryQueries<'_>) -> bool {
    let listed = queries.output(LOG_HEAD_MOVES.with(&["2"]), Vec::new(), Vec::new()).unwrap_or_default();
    let moves: Vec<&[u8]> = listed.split(|byte| *byte == 0).filter(|reason| !reason.is_empty()).collect();
    moves.is_empty() || moves.iter().any(|reason| reason.starts_with(MOVED_BY_A_CLONE))
}

/// Tell whether a filter driver is required where git runs at a place, yes when git could not say.
pub fn filter_may_be_required(git: &Git, place: &Path, driver: &str) -> bool {
    let setting = format!("{driver}.required");
    let call = crate::calls::CONFIG_FILTER_REQUIRED.with(&[setting.as_str()]);
    match git.run(&Request::new(Some(place), call)) {
        Ok(done) => !matches!(done.code, Some(0 | 1)) || String::from_utf8_lossy(&done.stdout).trim() == "true",
        Err(_) => true,
    }
}
