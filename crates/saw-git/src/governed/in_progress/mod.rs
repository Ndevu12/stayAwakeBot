//! Reads what a command left in progress in saw's holding copy, a merge, rebase, cherry-pick,
//! revert or staged changes, and carries it into the open folder.

mod arrived;
mod carry;
pub mod forms;
mod place;
mod read;
mod rebase_left;
mod record;
mod restore;
mod state_files;
mod versions;

use std::collections::{BTreeMap, BTreeSet};

use crate::governed::listings::IndexEntry;

pub use arrived::{Arrived, CONFLICT_VERSIONS_UNREAD, IN_PROGRESS, UNCARRIED, arrived_in_progress};
pub use carry::{WRITE_LEFT_PART_WAY, carry_in};
pub use place::{Placed, place};
pub use read::{read, stage_versions, unmerged_entries};
pub use rebase_left::{RebaseLeft, rebase_left};
pub use restore::{PUT_BACK_LEFT_PART_WAY, objects_of, restore};
pub use state_files::{branch_named, commits_named, operation_files, operation_left, trees_named};
pub use versions::{changed_by, files_brought, incoming_commits, sequence_left, versions_brought};

pub const MERGE: &str = "merge";
pub const REBASE: &str = "rebase";
pub const CHERRY_PICK: &str = "cherry-pick";
pub const REVERT: &str = "revert";
pub const STAGED: &str = "staged";
pub const CANNOT_CARRY: &str = "the update stops for conflicts that cannot be brought into the folder";
pub const CANNOT_CARRY_IN_PROGRESS: &str = "the update stops in a way that cannot be brought into the folder";
/// The most bytes read of one file an operation keeps.
pub const LARGEST_STATE_FILE: u64 = 64 << 20;

/// Name the git command that finishes an operation left in progress.
pub fn finish_command(operation: &str) -> &'static str {
    match operation {
        REBASE => "git rebase --continue",
        CHERRY_PICK => "git cherry-pick --continue",
        REVERT => "git revert --continue",
        _ => "git commit",
    }
}

/// What a command left in progress: the operation, incoming commit, landed tree, HEAD, conflicted
/// entries, digests of the operation's files, the picks left, and those files' bytes.
#[derive(Debug, Clone, Default)]
pub struct Stopped {
    pub operation: String,
    pub incoming: String,
    pub landed: String,
    pub head: String,
    pub stages: Vec<(String, String, String, String)>,
    pub file_digests: Vec<(String, String)>,
    pub picks: Vec<String>,
    pub files: BTreeMap<String, Vec<u8>>,
}

impl PartialEq for Stopped {
    fn eq(&self, other: &Stopped) -> bool {
        (&self.operation, &self.incoming, &self.landed, &self.head, &self.stages, &self.file_digests, &self.picks)
            == (&other.operation, &other.incoming, &other.landed, &other.head, &other.stages, &other.file_digests, &other.picks)
    }
}

impl Stopped {
    /// Name the paths left to resolve, sorted.
    pub fn conflicts(&self) -> Vec<String> {
        self.stages.iter().map(|(path, _, _, _)| path.clone()).collect::<BTreeSet<_>>().into_iter().collect()
    }

    /// Name the merged tree git keeps in `AUTO_MERGE`, empty when there is none.
    pub fn merged_tree(&self) -> String {
        self.files.get("AUTO_MERGE").map(|data| forms::id_in(data)).unwrap_or_default()
    }

    /// Group the conflicted index entries by path, each as (mode, object, stage).
    pub fn entries_by_path(&self) -> BTreeMap<Vec<u8>, Vec<IndexEntry>> {
        let mut grouped: BTreeMap<Vec<u8>, Vec<IndexEntry>> = BTreeMap::new();
        for (path, mode, oid, stage) in &self.stages {
            grouped.entry(path.as_bytes().to_vec()).or_default().push((mode.as_bytes().to_vec(), oid.as_bytes().to_vec(), stage.as_bytes().to_vec()));
        }
        grouped
    }
}
