//! What a `git push` sends: the ref lines git gives a pre-push hook, and the file versions their
//! commits introduce, read from the objects the repository holds.

mod adding;
mod listing;
mod remote;
mod repository;
mod scope;
mod through_links;
mod whole_history;

use std::collections::BTreeSet;

use saw_utils::encodings::surrogate_text::SurrogateText;

pub use adding::adding_commits;
pub use remote::remote_for_url;
pub use repository::{PushingRepository, pushing_repository};
pub use scope::{commits_reached, history_entries, introduced, tip_versions};
pub use through_links::{ToolFolders, names_through_links};
pub use whole_history::versions_added;

/// The most file versions one listing collects.
pub const MOST_VERSIONS_LISTED: usize = 200_000;

/// The part a file version plays in a push, this one or one an earlier check left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Added by the push's own new commits.
    NewWork,
    /// Served by a pushed ref that did not serve it before.
    Served,
    /// Carried by older history the remote is not shown to hold.
    History,
    /// New work an earlier push left to read.
    EarlierWork,
    /// History an earlier push left to read.
    EarlierHistory,
}

impl Role {
    /// Name the role as main writes it.
    pub fn as_text(self) -> &'static str {
        match self {
            Role::NewWork => "new work",
            Role::Served => "served",
            Role::History => "history",
            Role::EarlierWork => "earlier new work",
            Role::EarlierHistory => "earlier history",
        }
    }

    /// Give the role a version kept from an earlier check plays now, from the role it was kept with.
    pub fn earlier(kept: &str) -> Role {
        if kept == Role::History.as_text() || kept == Role::EarlierHistory.as_text() { Role::EarlierHistory } else { Role::EarlierWork }
    }

    /// Tell whether an earlier push left it to read.
    pub fn is_earlier(self) -> bool {
        matches!(self, Role::EarlierWork | Role::EarlierHistory)
    }

    /// Give the role a version is kept with for a later check: history or new work.
    pub fn kept(self) -> Role {
        if matches!(self, Role::History | Role::EarlierHistory) { Role::History } else { Role::NewWork }
    }
}

/// Tell whether an object name is git's all-zero placeholder.
pub fn is_absent(oid: &str) -> bool {
    oid.bytes().all(|byte| byte == b'0')
}

/// One line git gives a pre-push hook: a ref being pushed and what the remote holds for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushUpdate {
    pub local_ref: String,
    pub local_oid: String,
    pub remote_ref: String,
    pub remote_oid: String,
}

impl PushUpdate {
    /// Tell whether the line sends anything: a deletion or an unchanged ref does not.
    pub fn publishes(&self) -> bool {
        !is_absent(&self.local_oid) && self.local_oid != self.remote_oid
    }
}

/// Read the lines git gives a pre-push hook. Gives None when a line is not in git's four-field form.
pub fn read_push_updates(text: &str) -> Option<Vec<PushUpdate>> {
    let mut updates = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() != 4 || !is_object_id(fields[1]) || !is_object_id(fields[3]) {
            return None;
        }
        updates.push(PushUpdate {
            local_ref: fields[0].to_string(),
            local_oid: fields[1].to_string(),
            remote_ref: fields[2].to_string(),
            remote_oid: fields[3].to_string(),
        });
    }
    Some(updates)
}

fn is_object_id(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// A file version a push sends, by its own name or one a link gives it, and whether git stores a link or a program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Introduced {
    pub path: SurrogateText,
    pub oid: String,
    pub link: bool,
    pub commit: String,
    pub role: Role,
    pub executable: bool,
}

/// One commit with its parents.
pub type CommitWithParents = (String, Vec<String>);

/// Everything a push sends that the check established.
#[derive(Debug, Clone)]
pub struct PushScope {
    pub entries: Vec<Introduced>,
    /// The commits of the new work.
    pub work: Vec<CommitWithParents>,
    /// The trees pushed by themselves, under no commit.
    pub trees: Vec<String>,
    pub history: Vec<CommitWithParents>,
    pub history_role: Role,
    pub merges: Vec<String>,
    pub history_merges: Vec<String>,
    pub tips: Vec<(String, String)>,
    pub unnamed: Vec<String>,
    pub submodules: usize,
    /// The links a tool reads a changed file through and whose text the repository does not hold.
    pub links_not_held: BTreeSet<SurrogateText>,
    pub complete: bool,
}

impl Default for PushScope {
    fn default() -> PushScope {
        PushScope {
            entries: Vec::new(),
            work: Vec::new(),
            trees: Vec::new(),
            history: Vec::new(),
            history_role: Role::History,
            merges: Vec::new(),
            history_merges: Vec::new(),
            tips: Vec::new(),
            unnamed: Vec::new(),
            submodules: 0,
            links_not_held: BTreeSet::new(),
            complete: true,
        }
    }
}

/// The file versions a listing collected, the submodule commits among them and whether every one
/// was kept.
#[derive(Debug, Clone, Default)]
pub struct Collected {
    pub entries: Vec<Introduced>,
    pub submodules: usize,
    /// The links a tool reads a listed file through and whose text the repository does not hold.
    pub links_not_held: BTreeSet<SurrogateText>,
    pub complete: bool,
}
