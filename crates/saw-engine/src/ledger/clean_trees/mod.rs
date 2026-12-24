//! saw's records of the repository trees it checked clean or let in, by repository and policy: the
//! hooks' scan cache, the clean scans a run from git's settings made, and what `saw govern` let in.

pub(crate) mod roots;
mod entries;
mod saving;

use std::path::{Path, PathBuf};

use saw_model::judgement::Outcome;
use crate::records::Records;
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::write::AtALink;
use saw_utils::data_value::Value;

use crate::judge::Judgement;
use crate::ledger::record_file::{read_object, LoadProblem, Loaded};
use crate::policy::PolicyFingerprint;

pub use entries::{entry_for, remember_entry};
pub use saving::SaveError;

/// A complete clean scan of a repository's tree: its commit joined to the policy it was judged under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanKey(String);

impl CleanKey {
    /// Name a clean scan of a commit under a policy. Takes the commit and the policy, none when it
    /// has no name. Returns the key, or None for a policy with no name or a commit that is not 40 or
    /// 64 lower-case hex digits.
    pub fn of(commit: &str, policy: Option<&PolicyFingerprint>) -> Option<CleanKey> {
        let policy = policy?;
        named_by_git(commit).then(|| CleanKey(format!("{commit}:{}", policy.as_text())))
    }

    /// Return the key's text.
    pub fn as_text(&self) -> &str {
        &self.0
    }

    /// Name the clean scan of another commit under this key's policy, None for a commit git would not name.
    fn at_commit(&self, commit: &str) -> Option<CleanKey> {
        let (_, policy) = self.0.split_once(':')?;
        named_by_git(commit).then(|| CleanKey(format!("{commit}:{policy}")))
    }
}

fn named_by_git(commit: &str) -> bool {
    matches!(commit.len(), 40 | 64) && commit.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Which record of trees checked clean or let in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreesRecord {
    /// The hooks' scan cache, which also lists the repositories saw's hooks were given.
    ScanCache,
    /// The clean scans a run from git's settings made.
    SettingsScans,
    /// The trees `saw govern` let in, clean or residue.
    GovernApplied,
    /// The held trees the user let in, with the verdict saw gave each.
    GovernAccepted,
    /// The file contents `saw govern` let in, under the policy they were judged by.
    GovernLetInBlobs,
}

impl TreesRecord {
    fn path(self, stores: &Stores) -> PathBuf {
        match self {
            TreesRecord::ScanCache => stores.hook_scan_cache(),
            TreesRecord::SettingsScans => stores.hook_settings_scans(),
            TreesRecord::GovernApplied => stores.govern_applied(),
            TreesRecord::GovernAccepted => stores.govern_accepted(),
            TreesRecord::GovernLetInBlobs => stores.govern_let_in_blobs(),
        }
    }
}

/// One record of trees checked clean: for each repository's real path, the key of its last clean
/// scan, or empty text for a repository listed with none.
#[derive(Debug, Clone)]
pub struct CleanTrees {
    which: TreesRecord,
    path: PathBuf,
    entries: Vec<(Value, Value)>,
}

impl CleanTrees {
    /// Read a record of trees. Takes the records, the stores naming where it is kept and which
    /// record. Returns it with every entry as written, empty for a record not there, and empty with
    /// the problem for a record that could not be read.
    pub fn load(records: &Records, stores: &Stores, which: TreesRecord) -> Loaded<CleanTrees> {
        let path = which.path(stores);
        let (entries, problem) = match read_object(records, &path, AtALink::FollowTrusted) {
            Ok(Some(body)) => (body.iter().collect(), None),
            Ok(None) => (Vec::new(), None),
            Err(problem) => (Vec::new(), Some(problem)),
        };
        Loaded { record: CleanTrees { which, path, entries }, problem }
    }

    /// Return which record this is.
    pub fn which(&self) -> TreesRecord {
        self.which
    }

    /// Return where the record is kept.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn holds(&self, root: &Path, key: &CleanKey) -> bool {
        self.held_for(root) == Some(key.as_text())
    }

    fn held_for(&self, root: &Path) -> Option<&str> {
        let root = roots::written_as(root)?;
        self.entries.iter().find(|(named, _)| roots::same_text(named, &root)).and_then(|(_, held)| held.as_text())
    }

    fn set(&mut self, root: &Path, held: Value) -> bool {
        let Some(root) = roots::written_as(root) else { return false };
        self.entries.retain(|(named, _)| roots::names_a_folder(named));
        match self.entries.iter_mut().find(|(named, _)| roots::same_text(named, &root)) {
            Some(entry) => entry.1 = held,
            None => self.entries.push((Value::text(root), held)),
        }
        true
    }
}

/// What recording a repository did: why the record read just before was empty when it could not be
/// read, and whether the repository was written, or why the record was not.
#[derive(Debug)]
#[must_use = "a record that could not be read or written must be reported"]
pub struct Remembered {
    pub problem: Option<LoadProblem>,
    pub written: Result<bool, SaveError>,
}

/// Record a clean judgement of a whole tree, or of the changes after a commit this read holds clean
/// under the key's policy, reading and writing the record in one step.
pub fn remember_clean(records: &Records, stores: &Stores, which: TreesRecord, root: &Path, key: &CleanKey, judgement: &Judgement) -> Remembered {
    let coverage = judgement.coverage();
    let since = coverage.changes_since.as_deref().filter(|_| coverage.is_complete() && coverage.narrowed_to.is_empty() && coverage.left_out.is_empty());
    let earlier = since.map(|commit| key.at_commit(commit));
    if judgement.outcome() != Outcome::Clean || !(coverage.reads_the_whole_subject() || matches!(earlier, Some(Some(_)))) {
        return Remembered { problem: None, written: Ok(false) };
    }
    let Loaded { mut record, problem } = CleanTrees::load(records, stores, which);
    if let Some(Some(earlier)) = &earlier
        && !record.holds(root, earlier)
    {
        return Remembered { problem, written: Ok(false) };
    }
    let written = if record.set(root, Value::Text(key.as_text().to_string())) { record.save(records).map(|()| true) } else { Ok(false) };
    Remembered { problem, written }
}

/// Record a clean reading of every file a working tree tracks, each named, under the key's policy.
pub fn remember_tracked_files_clean(records: &Records, stores: &Stores, root: &Path, key: &CleanKey, judgement: &Judgement) -> Remembered {
    if judgement.outcome() != Outcome::Clean || !judgement.coverage().is_complete() {
        return Remembered { problem: None, written: Ok(false) };
    }
    remember(records, stores, TreesRecord::SettingsScans, root, Value::Text(key.as_text().to_string()))
}

/// Name the commit saw remembers a repository clean at under a policy, reading the hooks' scan
/// cache and then the settings scans afresh, None when neither holds it clean under that policy.
pub fn recorded_clean_commit(records: &Records, stores: &Stores, root: &Path, policy: &PolicyFingerprint) -> Option<String> {
    [TreesRecord::ScanCache, TreesRecord::SettingsScans].into_iter().find_map(|which| {
        let loaded = CleanTrees::load(records, stores, which).record;
        let (commit, held_policy) = loaded.held_for(root)?.split_once(':')?;
        (held_policy == policy.as_text() && named_by_git(commit)).then(|| commit.to_string())
    })
}

/// Record a repository with no clean scan to skip, reading the record afresh and writing it in the
/// same step, keeping the repository listed and dropping each repository whose folder is gone.
/// Takes the records, the stores, which record and the root. Returns what it did, writing nothing
/// for a root saw cannot resolve.
pub fn remember_not_clean(records: &Records, stores: &Stores, which: TreesRecord, root: &Path) -> Remembered {
    remember(records, stores, which, root, Value::Text(String::new()))
}

pub(super) fn remember(records: &Records, stores: &Stores, which: TreesRecord, root: &Path, held: Value) -> Remembered {
    let Loaded { mut record, problem } = CleanTrees::load(records, stores, which);
    let written = if record.set(root, held) { record.save(records).map(|()| true) } else { Ok(false) };
    Remembered { problem, written }
}

/// Tell whether saw remembers a complete clean scan of a repository, in the hooks' scan cache or
/// among the clean scans a run from git's settings made, reading both afresh. Takes the records,
/// the stores, the root and the key. Returns the answer, no while a record cannot be read.
pub fn scanned_clean(records: &Records, stores: &Stores, root: &Path, key: &CleanKey) -> bool {
    [TreesRecord::ScanCache, TreesRecord::SettingsScans].into_iter().any(|which| CleanTrees::load(records, stores, which).record.holds(root, key))
}
