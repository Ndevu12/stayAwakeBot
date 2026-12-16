//! Reads a repository's history by running git, only through saw's git runner.

mod borrowed;
mod commits;
mod objects;
pub mod reads;
mod trees;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::program_text::decoded_text;

use saw_platform::programs::Finished;
use crate::history_tips::refs_containing;
use crate::own_view::OwnView;
use crate::{Context, Git, Pass, Request};
use saw_platform::sandbox::scratch::Scratch;

pub use borrowed::Borrowed;

use crate::history::reads::{Entry, HistoryReads, ObjectReads, Replay, ReplayError};

/// One repository git is asked about, the git that answers and the pass it runs in.
pub struct GitRepo<'a> {
    repo: PathBuf,
    git: &'a Git,
    pass: Option<&'a Pass>,
}

impl<'a> GitRepo<'a> {
    /// Name a repository to ask about. Takes its folder, the git handle and the pass the scan runs
    /// in, None for none. Returns it.
    pub fn new(repo: &Path, git: &'a Git, pass: Option<&'a Pass>) -> GitRepo<'a> {
        GitRepo { repo: repo.to_path_buf(), git, pass }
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

    /// Run one git command here. Takes the context, the arguments and what to write to its input.
    /// Returns what git did, or None when git could not run or was refused.
    fn finished(&self, context: Context, args: &[&str], stdin: Option<Vec<u8>>) -> Option<Finished> {
        let mut request = Request::new(context, Some(&self.repo), args);
        request.stdin = stdin;
        let answer = match self.pass {
            Some(pass) => self.git.run_in(pass, &request),
            None => self.git.run(&request),
        };
        answer.ok()
    }

    /// Run a read-only command and read its output as text. Takes the arguments. Returns whether it
    /// exited with 0 and its text, or None when git could not run.
    fn text(&self, args: &[&str]) -> Option<(bool, String)> {
        self.finished(Context::Untrusted, args, None).map(|done| (done.succeeded(), decoded_text(&done.stdout)))
    }

    /// Run a read-only command that must succeed. Takes the arguments. Returns its text, or None.
    fn answer(&self, args: &[&str]) -> Option<String> {
        self.text(args).filter(|(succeeded, _)| *succeeded).map(|(_, text)| text)
    }

    /// Run a read-only command and read its output trimmed, empty when it failed. Takes the
    /// arguments. Returns the text.
    fn trimmed(&self, args: &[&str]) -> String {
        self.answer(args).map(|text| text.trim_matches(is_space).to_string()).unwrap_or_default()
    }

    /// Run a read-only command fed nothing, naming paths byte for byte after its arguments, and read
    /// its raw output. Takes the arguments, which end with `--`, and the paths. Returns the output,
    /// or None when it did not succeed.
    fn listing(&self, args: &[&str], paths: Vec<Vec<u8>>) -> Option<Vec<u8>> {
        let mut request = Request::new(Context::Untrusted, Some(&self.repo), args);
        request.stdin = Some(Vec::new());
        request.paths = paths;
        let answer = match self.pass {
            Some(pass) => self.git.run_in(pass, &request),
            None => self.git.run(&request),
        };
        answer.ok().filter(Finished::succeeded).map(|done| done.stdout)
    }

    /// Run a read-only command fed some bytes, reading its raw output. Takes the arguments and the
    /// bytes. Returns the output, or None when it did not succeed.
    fn bytes_fed(&self, args: &[&str], stdin: Vec<u8>) -> Option<Vec<u8>> {
        self.finished(Context::Untrusted, args, Some(stdin)).filter(Finished::succeeded).map(|done| done.stdout)
    }
}

impl ObjectReads for GitRepo<'_> {
    fn parents(&self, commit: &str) -> Option<Vec<String>> {
        commits::parents(self, commit)
    }

    fn changed_paths(&self, base: &str, target: &str, diff_filter: &str) -> Option<BTreeSet<String>> {
        commits::changed_paths(self, base, target, diff_filter)
    }

    fn added_text(&self, base: &str, target: &str, path: &str) -> Option<String> {
        commits::added_text(self, base, target, path)
    }

    fn entry_at(&self, treeish: &str, path: &str) -> Option<Option<Entry>> {
        trees::entry_at(self, treeish, path)
    }

    fn entries_at(&self, treeish: &str, paths: Option<&[SurrogateText]>) -> Option<Vec<(SurrogateText, Entry)>> {
        trees::entries_at(self, treeish, paths)
    }

    fn blob_text(&self, oid: &str) -> Option<String> {
        self.bytes_fed(&["cat-file", "blob", oid], Vec::new()).map(|bytes| decoded_text(&bytes))
    }

    fn blob_sizes(&self, oids: &[String]) -> Option<BTreeMap<String, u64>> {
        objects::blob_sizes(self, oids).map(|sizes| sizes.into_iter().collect())
    }

    fn read_blobs(&self, oids: &[String], largest: u64, total: u64) -> BTreeMap<String, Vec<u8>> {
        objects::read_blobs(self, oids, largest, total)
    }

    fn merge_base(&self, commits: &[String]) -> String {
        commits::merge_base(self, commits)
    }
}

/// The history of a repository, read by running git.
pub struct GitHistory<'a> {
    objects: GitRepo<'a>,
    scratch: &'a Scratch,
}

impl<'a> GitHistory<'a> {
    /// Name the repository whose history is read. Takes its folder, the git handle, the pass the
    /// scan runs in (None for none) and the run's scratch area, where replay repositories are made.
    /// Returns the history.
    pub fn new(repo: &Path, git: &'a Git, pass: Option<&'a Pass>, scratch: &'a Scratch) -> GitHistory<'a> {
        GitHistory { objects: GitRepo::new(repo, git, pass), scratch }
    }
}

impl HistoryReads for GitHistory<'_> {
    fn objects(&self) -> &dyn ObjectReads {
        &self.objects
    }

    fn is_git_repo(&self) -> bool {
        self.objects.trimmed(&["rev-parse", "--is-inside-work-tree"]) == "true"
    }

    fn merge_commits(&self) -> Option<Vec<String>> {
        commits::merge_commits(&self.objects)
    }

    fn replay(&self) -> Result<Box<dyn Replay + '_>, ReplayError> {
        Ok(Box::new(Borrowed::borrow(&self.objects, self.scratch)?))
    }

    fn blob_id_at(&self, revision: &str, path: &str) -> Option<String> {
        let (succeeded, text) = self.objects.text(&["rev-parse", &format!("{revision}:{path}")])?;
        let oid = text.trim_matches(is_space);
        (succeeded && !oid.is_empty()).then(|| oid.to_string())
    }

    fn tree_asked(&self, revision: &str) -> bool {
        self.objects.text(&["rev-parse", &format!("{revision}^{{tree}}")]).is_some()
    }

    fn author_email(&self, commit: &str) -> Option<String> {
        let shown = self.objects.trimmed(&["show", "-s", "--format=%an%x09%ae%x09%cI%x09%s", commit]);
        let parts: Vec<&str> = shown.split('\t').collect();
        (parts.len() >= 4).then(|| parts[1].to_string())
    }

    fn refs_containing(&self, commit: &str) -> Option<Vec<String>> {
        refs_containing(&OwnView::new(self.objects.git, self.objects.pass, &self.objects.repo), commit)
    }
}
