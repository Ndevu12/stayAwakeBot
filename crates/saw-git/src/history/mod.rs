//! Reads a repository's history by running git, only through saw's git runner.

pub(crate) mod borrowed;
pub mod blob_places;
pub mod deliveries;
mod commits;
mod compared_on_windows;
pub mod copied_store;
mod duplicated_copies;
pub mod file_versions;
pub mod folders;
pub mod links_followed;
mod listed_folders;
mod missing_folders;
pub(crate) mod objects;
pub mod object_hash;
pub mod reads;
pub mod shared_copies;
mod store_census;
mod trees;
mod path_versions;
mod places_outside;
mod read_before;
mod spellings;
mod stored_folders;
pub use path_versions::PathVersions;
pub use commits::{merge_commits, written_versions};

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::program_text::decoded_text;

use saw_platform::programs::Finished;
use saw_platform::programs::streaming::Streaming;
use crate::history_tips::refs_containing;
use crate::inside_a_repository::is_bare_repository;
use crate::own_view::OwnView;
use crate::calls::{CAT_FILE_BLOB, REV_PARSE_COMMON_DIR, REV_PARSE_REVISION, SHOW_AUTHOR};
use crate::{Call, Git, Pass, Request};
use saw_platform::sandbox::scratch::Scratch;

pub use borrowed::Borrowed;

use crate::history::missing_folders::MissingFolders;
use crate::history::read_before::ReadBefore;
use crate::history::reads::{AddedHunk, Entry, HistoryReads, ObjectReads, Replay, ReplayError, WrittenVersion};

/// One repository git is asked about, the git that answers and the pass it runs in.
pub struct GitRepo<'a> {
    repo: PathBuf,
    git: &'a Git,
    pass: Option<&'a Pass>,
    missing_folders: MissingFolders,
    read_before: Rc<ReadBefore>,
}

impl<'a> GitRepo<'a> {
    /// Name a repository to ask about. Takes its folder, the git handle and the pass the scan runs
    /// in, None for none. Returns it.
    pub fn new(repo: &Path, git: &'a Git, pass: Option<&'a Pass>) -> GitRepo<'a> {
        GitRepo { repo: repo.to_path_buf(), git, pass, missing_folders: MissingFolders::gone_over(), read_before: Rc::default() }
    }

    /// Tell whether the repository holds any commit. Returns the answer, or None when git could not
    /// answer.
    pub fn holds_a_commit(&self) -> Option<bool> {
        commits::holds_a_commit(self)
    }

    /// Count the commits every reference reaches, zero when git gives no count.
    pub fn commits_every_reference_reaches(&self) -> u64 {
        commits::commits_every_reference_reaches(self)
    }

    /// Make one call here, given paths byte for byte and writing bytes to its input.
    fn finished(&self, call: Call, paths: Vec<Vec<u8>>, stdin: Option<Vec<u8>>) -> Option<Finished> {
        let mut request = Request::new(Some(&self.repo), call);
        request.paths = paths;
        request.stdin = stdin;
        let answer = match self.pass {
            Some(pass) => self.git.run_in(pass, &request),
            None => self.git.run(&request),
        };
        answer.ok()
    }

    /// Read whether a call exited with 0 and its text.
    fn text(&self, call: Call) -> Option<(bool, String)> {
        self.finished(call, Vec::new(), None).map(|done| (done.succeeded(), decoded_text(&done.stdout)))
    }

    /// Read the text of a call that must succeed.
    fn answer(&self, call: Call) -> Option<String> {
        self.text(call).filter(|(succeeded, _)| *succeeded).map(|(_, text)| text)
    }

    /// Read the text of a call that must succeed, given paths byte for byte.
    fn answer_at(&self, call: Call, paths: Vec<Vec<u8>>) -> Option<String> {
        self.finished(call, paths, None).filter(Finished::succeeded).map(|done| decoded_text(&done.stdout))
    }

    /// Read the trimmed text of a call, empty when it failed.
    fn trimmed(&self, call: Call) -> String {
        self.answer(call).map(|text| text.trim_matches(is_space).to_string()).unwrap_or_default()
    }

    /// Read the raw output of a call fed nothing, given paths byte for byte.
    fn listing(&self, call: Call, paths: Vec<Vec<u8>>) -> Option<Vec<u8>> {
        let mut request = Request::new(Some(&self.repo), call);
        request.stdin = Some(Vec::new());
        request.paths = paths;
        let answer = match self.pass {
            Some(pass) => self.git.run_in(pass, &request),
            None => self.git.run(&request),
        };
        answer.ok().filter(Finished::succeeded).map(|done| done.stdout)
    }

    /// Start a call fed some bytes, its output read while it runs.
    fn streamed(&self, call: Call, stdin: Vec<u8>) -> Option<Streaming> {
        let mut request = Request::new(Some(&self.repo), call);
        request.stdin = Some(stdin);
        self.git.stream(self.pass, &request).ok()
    }

    /// Read the raw output of a call fed some bytes.
    fn bytes_fed(&self, call: Call, stdin: Vec<u8>) -> Option<Vec<u8>> {
        self.finished(call, Vec::new(), Some(stdin)).filter(Finished::succeeded).map(|done| done.stdout)
    }
}

impl ObjectReads for GitRepo<'_> {
    fn parents(&self, commit: &str) -> Option<Vec<String>> {
        commits::parents(self, commit)
    }

    fn changed_paths(&self, base: &str, target: &str, diff_filter: &str) -> Option<BTreeSet<SurrogateText>> {
        commits::changed_paths(self, base, target, diff_filter)
    }

    fn added_text(&self, base: &str, target: &str, path: &SurrogateText) -> Option<String> {
        commits::added_text(self, base, target, path)
    }

    fn added_hunks(&self, base: &str, target: &str, path: &SurrogateText) -> Option<Vec<AddedHunk>> {
        commits::added_hunks(self, base, target, path)
    }

    fn merged_with_base(&self, ours: &str, base: &str, theirs: &str) -> Option<String> {
        commits::merged_with_base(self, ours, base, theirs)
    }

    fn entry_at(&self, treeish: &str, path: &SurrogateText) -> Option<Option<Entry>> {
        trees::entry_at(self, treeish, path)
    }

    fn entries_at(&self, treeish: &str, paths: Option<&[SurrogateText]>) -> Option<Vec<(SurrogateText, Entry)>> {
        trees::entries_at(self, treeish, paths)
    }

    fn blob_text(&self, oid: &str) -> Option<String> {
        self.bytes_fed(CAT_FILE_BLOB.with(&[oid]), Vec::new()).map(|bytes| decoded_text(&bytes))
    }

    fn blob_sizes(&self, oids: &[String]) -> Option<BTreeMap<String, u64>> {
        objects::blob_sizes(self, oids).map(|sizes| sizes.into_iter().collect())
    }

    fn read_blobs(&self, oids: &[String], largest: u64, total: u64) -> BTreeMap<String, Vec<u8>> {
        objects::read_blobs(self, oids, largest, total)
    }

    fn visit_blobs(&self, oids: &[String], largest: u64, total: u64, visit: &mut dyn FnMut(&str, &[u8])) -> BTreeSet<String> {
        objects::visit_blobs(self, oids, largest, total, visit)
    }

    fn merge_base(&self, commits: &[String]) -> String {
        commits::merge_base(self, commits)
    }
}

/// The history of a repository, read by running git.
pub struct GitHistory<'a> {
    objects: GitRepo<'a>,
    scratch: &'a Scratch,
    copy_limits: Option<copied_store::CopyLimits>,
    copies: Option<&'a shared_copies::SharedCopies<'a>>,
    revision: Option<String>,
}

impl<'a> GitHistory<'a> {
    /// Name the repository whose history is read. Takes its folder, the git handle, the pass the
    /// scan runs in (None for none) and the run's scratch area, where replay repositories are made.
    /// Returns the history.
    pub fn new(repo: &Path, git: &'a Git, pass: Option<&'a Pass>, scratch: &'a Scratch) -> GitHistory<'a> {
        GitHistory { objects: GitRepo::new(repo, git, pass), scratch, copy_limits: None, copies: None, revision: None }
    }

    /// Read the history as of a revision a copy holds: the repository counts as one to read when it
    /// holds that commit, and its merges and written versions take in what the revision reaches.
    pub fn at_revision(self, revision: String) -> GitHistory<'a> {
        GitHistory { revision: Some(revision), ..self }
    }

    /// Hold the copy of the scanned repository's objects within limits other than the scratch area's free space.
    pub fn copying_within(self, limits: copied_store::CopyLimits) -> GitHistory<'a> {
        GitHistory { copy_limits: Some(limits), ..self }
    }

    /// Replay merges over the scan's one copy of the repository's objects, None to copy them for each replay.
    pub fn sharing(self, copies: Option<&'a shared_copies::SharedCopies<'a>>) -> GitHistory<'a> {
        GitHistory { copies, ..self }
    }
}

impl HistoryReads for GitHistory<'_> {
    fn objects(&self) -> &dyn ObjectReads {
        &self.objects
    }

    fn is_git_repo(&self) -> bool {
        match &self.revision {
            Some(revision) => self.objects.answer(REV_PARSE_REVISION.with(&[&format!("{revision}^{{commit}}")])).is_some(),
            None => self.objects.is_work_tree() || is_bare_repository(self.objects.git, self.objects.pass, &self.objects.repo) == Some(true),
        }
    }

    fn head_revision(&self) -> &str {
        self.revision.as_deref().unwrap_or("HEAD")
    }

    fn merge_commits(&self) -> Option<Vec<String>> {
        commits::merge_commits(&self.objects, self.revision.as_deref())
    }

    fn written_versions(&self) -> Option<Vec<WrittenVersion>> {
        commits::written_versions(&self.objects, self.revision.as_deref())
    }

    fn object_store(&self) -> Option<String> {
        let common = self.objects.trimmed(REV_PARSE_COMMON_DIR.call());
        (!common.is_empty()).then(|| format!("{common}/objects"))
    }

    fn replay(&self) -> Result<Box<dyn Replay + '_>, ReplayError> {
        Ok(Box::new(Borrowed::borrow(&self.objects, self.scratch, self.copy_limits, self.copies)?))
    }

    fn blob_id_at(&self, revision: &str, path: &SurrogateText) -> Option<String> {
        self.objects.entries_at(revision, Some(std::slice::from_ref(path)))?.pop().map(|(_, entry)| entry.oid)
    }

    fn tree_asked(&self, revision: &str) -> bool {
        self.objects.text(REV_PARSE_REVISION.with(&[&format!("{revision}^{{tree}}")])).is_some()
    }

    fn author_email(&self, commit: &str) -> Option<String> {
        let shown = self.objects.trimmed(SHOW_AUTHOR.with(&[commit]));
        let parts: Vec<&str> = shown.split('\t').collect();
        (parts.len() >= 4).then(|| parts[1].to_string())
    }

    fn refs_containing(&self, commit: &str) -> Option<Vec<String>> {
        refs_containing(&OwnView::new(self.objects.git, self.objects.pass, &self.objects.repo), commit)
    }
}
