//! The reads of a repository's history the git-history matcher makes: the trait it reads through,
//! and what those reads answer.

use std::collections::{BTreeMap, BTreeSet};

use saw_utils::encodings::surrogate_text::SurrogateText;

/// The mode git stores a directory under.
pub const TREE_MODE: &str = "040000";
/// The mode git stores a submodule under.
pub const GITLINK_MODE: &str = "160000";
/// The mode git gives an ordinary file.
pub const FILE_MODE: &str = "100644";
/// The mode git gives a file that can be run.
pub const EXECUTABLE_MODE: &str = "100755";
/// The mode git stores a symbolic link under.
pub const SYMLINK_MODE: &str = "120000";

/// One entry a commit or tree stores: its mode and its object id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub mode: String,
    pub oid: String,
}

impl Entry {
    /// Tell whether the entry holds text of its own: neither a submodule nor a directory. Returns
    /// the answer.
    pub fn is_blob(&self) -> bool {
        self.mode != GITLINK_MODE && self.mode != TREE_MODE
    }
}

/// The blob ids a conflicted path holds in the merge base, ours and theirs, None where that version has no file text: no file, or a submodule.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConflictVersions {
    pub base: Option<String>,
    pub ours: Option<String>,
    pub theirs: Option<String>,
}

/// The lines a diff adds in one place: the 0-based range of old lines they replace, and the lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddedHunk {
    pub old_start: usize,
    pub old_end: usize,
    pub lines: Vec<String>,
}

/// One file version a commit that is not a merge wrote: the commit, the path, its blob and the blob its parent held there, None for none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrittenVersion {
    pub commit: String,
    pub path: SurrogateText,
    pub blob: String,
    pub before: Option<String>,
}

/// The tree a clean 3-way merge of two commits writes, and each path where it conflicted with its versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoMerge {
    pub tree: String,
    pub conflicted: BTreeMap<SurrogateText, ConflictVersions>,
}

/// Reads the objects one repository holds. Each read answers None where git could not answer.
pub trait ObjectReads {
    /// Read the parents a commit stores. Takes the commit. Returns them, or None.
    fn parents(&self, commit: &str) -> Option<Vec<String>>;

    /// List the paths that differ between two commits or trees. Takes the base, the target and the
    /// `git diff --diff-filter` letters to keep. Returns the paths, or None.
    fn changed_paths(&self, base: &str, target: &str, diff_filter: &str) -> Option<BTreeSet<SurrogateText>>;

    /// Read the lines the diff from a base to a target adds to a path. Takes the base, the target
    /// and the path. Returns the added lines joined by newlines, or None.
    fn added_text(&self, base: &str, target: &str, path: &SurrogateText) -> Option<String>;

    /// Read the hunks the diff from a base to a target adds to a path, in order, None when git could not answer.
    fn added_hunks(&self, base: &str, target: &str, path: &SurrogateText) -> Option<Vec<AddedHunk>>;

    /// Merge three blobs, ours, base and theirs, each conflict printed with its base lines, None when git could not answer.
    fn merged_with_base(&self, ours: &str, base: &str, theirs: &str) -> Option<String>;

    /// Read the entry a commit or tree holds at a path. Takes the commit or tree and the path.
    /// Returns None when git could not answer, else the path's own entry, the submodule's entry
    /// when a submodule holds the path, or None when nothing is there.
    fn entry_at(&self, treeish: &str, path: &SurrogateText) -> Option<Option<Entry>>;

    /// Read the entries a commit or tree holds at several paths. Takes the commit or tree and the
    /// paths as main holds them, None for every file it holds. Returns each path with an entry of
    /// its own there, in the order asked (git's order for every file), each name read with every
    /// byte that is not UTF-8 kept as main keeps it, or None.
    fn entries_at(&self, treeish: &str, paths: Option<&[SurrogateText]>) -> Option<Vec<(SurrogateText, Entry)>>;

    /// Read one stored blob as text, decoded and line-ended as git's text output reaches saw. Takes
    /// the object id. Returns the text, or None.
    fn blob_text(&self, oid: &str) -> Option<String>;

    /// Ask the size of several stored blobs, reading none. Takes the ids. Returns each blob's size,
    /// or None.
    fn blob_sizes(&self, oids: &[String]) -> Option<BTreeMap<String, u64>>;

    /// Read stored blobs in one pass, smallest first. Takes the ids, the largest blob to read and
    /// the most bytes in all. Returns each blob read whole; one too large, missing or past the
    /// total is left out.
    fn read_blobs(&self, oids: &[String], largest: u64, total: u64) -> BTreeMap<String, Vec<u8>>;

    /// Hand each blob `read_blobs` would read to a visitor, one at a time, and give the ids handed over.
    fn visit_blobs(&self, oids: &[String], largest: u64, total: u64, visit: &mut dyn FnMut(&str, &[u8])) -> BTreeSet<String> {
        let read = self.read_blobs(oids, largest, total);
        read.iter().for_each(|(oid, body)| visit(oid, body));
        read.into_keys().collect()
    }

    /// Find the merge base of several commits. Takes the commits. Returns the first base git
    /// names, or an empty text when git named none or could not answer.
    fn merge_base(&self, commits: &[String]) -> String;
}

/// Why no repository was made to replay merges in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    /// It could not be made, as main's `BorrowError`: each merge is read against its first parent
    /// instead. Holds the warning main prints, kept as a note.
    Unavailable(String),
    /// Making it failed where main raises out of the scan, so the folder could not be scanned.
    /// Holds why.
    Failed(String),
}

/// A repository saw owns that reads the scanned repository's objects, where git replays merges.
pub trait Replay {
    /// Return the reads of this repository's objects, the scanned repository's included.
    fn objects(&self) -> &dyn ObjectReads;

    /// Name each object git refused as part of a SHA-1 collision attack while the replay was made.
    fn collision_attacks(&self) -> Vec<String> {
        Vec::new()
    }

    /// Take the notices the replay has left.
    fn notices(&self) -> Vec<String> {
        Vec::new()
    }

    /// Replay git's clean 3-way merge of two commits. Takes their object ids. Returns the merge, or
    /// None when git has none to give.
    fn merge_tree(&self, first: &str, second: &str) -> Option<AutoMerge>;
}

/// Reads the history of the scanned repository.
pub trait HistoryReads {
    /// Return the reads of the repository's objects.
    fn objects(&self) -> &dyn ObjectReads;

    /// Tell whether the history can be read: the folder is inside a git working tree or a bare
    /// repository, or the repository holds the revision the history is read at.
    fn is_git_repo(&self) -> bool;

    /// Name the revision the history stands at: HEAD, or the revision a copy holds.
    fn head_revision(&self) -> &str {
        "HEAD"
    }

    /// List the merges that changed what their first parent holds, on every branch, tag and
    /// fetched branch. Returns their ids, newest first, or None.
    fn merge_commits(&self) -> Option<Vec<String>>;

    /// List each file version the commits that are not merges wrote, on every branch, tag and fetched branch, None when git could not answer.
    fn written_versions(&self) -> Option<Vec<WrittenVersion>>;

    /// Name the folder that holds the repository's objects, None when git could not answer.
    fn object_store(&self) -> Option<String> {
        None
    }

    /// Make a repository saw owns over this one's objects. Returns it, or why it was not made.
    fn replay(&self) -> Result<Box<dyn Replay + '_>, ReplayError>;

    /// Read the blob a revision holds at a path. Takes the revision and the path. Returns its id,
    /// or None.
    fn blob_id_at(&self, revision: &str, path: &SurrogateText) -> Option<String>;

    /// Tell whether git ran to read a revision's tree, whatever it answered. Takes the revision.
    /// Returns the answer.
    fn tree_asked(&self, revision: &str) -> bool;

    /// Read who wrote a commit. Takes the commit. Returns the author's email, or None.
    fn author_email(&self, commit: &str) -> Option<String>;

    /// Name the branches, fetched branches and tags whose history holds a commit. Takes the commit.
    /// Returns their short names, or None.
    fn refs_containing(&self, commit: &str) -> Option<Vec<String>>;
}
