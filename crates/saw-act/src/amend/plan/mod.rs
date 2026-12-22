//! The repair plan of `saw fix amend`: which findings are repaired in place, which files are taken
//! out whole or put back, what is put to the operator, and what still reaches the payload.

mod carriers;
mod content;
mod operator_items;
mod purges;
mod refs_left;
mod removals;
mod substitutes;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use saw_git::{Git, LOCAL_TIMEOUT};
use saw_git::history::GitRepo;
use saw_git::merge::Unread;
use saw_git::own_view::OwnView;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::remediation::delivery::MAX_PATH_HISTORY;

pub use super::history::Repair;
pub use carriers::{TextCheck, add_version_carriers, commits_after, confirmed_deliveries, former_paths, holding_a_confirmed_version, only_the_confirmed, path_at, where_held};
pub use content::{ContentTarget, content_targets, foreign_targets, predates_content_targets, unhandled_confirmed};
pub use operator_items::{path_items, uncertain_items, unhandled_items};
pub use purges::{Purges, carrying_commits, purge_carriers, register_merge_file_removal, register_operator_removal, register_purge};
pub use refs_left::{branches_left, checkout_in_the_way, refs_still_reaching};
pub use removals::{Removals, after_delivery, delivered_removals, foreign_history, register_blob_removal, register_removal};
pub use substitutes::{CleanAncestor, Substitutes, clean_ancestor, register_substitute, register_supply};

/// Judges a commit's version of a path: None when it carries no payload, else the oracle's verdict.
pub type Survives<'s> = &'s dyn Fn(&str, &SurrogateText) -> Option<String>;

/// Each path with the commits that hold it.
pub type Holders = BTreeMap<SurrogateText, BTreeSet<String>>;

/// The repository a plan reads: the git handle, its folder, its objects and its own view of its refs,
/// with the most commits of one path's history walked and when walking the refs one by one stops.
pub struct PlanRepo<'a> {
    pub git: &'a Git,
    pub repo: &'a Path,
    pub objects: &'a GitRepo<'a>,
    pub view: &'a OwnView<'a>,
    pub most_path_commits: usize,
    pub ref_walk_deadline: fn() -> Instant,
}

impl<'a> PlanRepo<'a> {
    /// Read a repository within main's bounds.
    pub fn new(git: &'a Git, repo: &'a Path, objects: &'a GitRepo<'a>, view: &'a OwnView<'a>) -> PlanRepo<'a> {
        PlanRepo { git, repo, objects, view, most_path_commits: MAX_PATH_HISTORY, ref_walk_deadline: local_deadline }
    }
}

/// How an amend reaches the operator and the remote: the push callback, the session credential for
/// the authority gate, where the operator's own git config lives, and the interactive resolver.
pub struct Operator<Push, Resolve> {
    pub pusher: Option<Push>,
    pub identity_fallback: Option<String>,
    pub operator_context: Option<PathBuf>,
    pub resolver: Option<Resolve>,
}

impl<Push, Resolve> Default for Operator<Push, Resolve> {
    fn default() -> Self {
        Operator { pusher: None, identity_fallback: None, operator_context: None, resolver: None }
    }
}

/// The time a local git walk may take from now.
fn local_deadline() -> Instant {
    Instant::now() + LOCAL_TIMEOUT
}

/// What scheduling one step came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheduled {
    Done,
    /// The history is too long to walk.
    TooLarge,
    /// The operator's content itself carries a payload.
    Carries,
    /// The operator's content could not be stored.
    Unwritable,
}

impl Scheduled {
    /// The name main gives the outcome, empty when it was scheduled.
    pub fn name(self) -> &'static str {
        match self {
            Scheduled::Done => "",
            Scheduled::TooLarge => "too-large",
            Scheduled::Carries => "carries",
            Scheduled::Unwritable => "unwritable",
        }
    }
}

/// Why a removal stopped: git could not read something, or the commit that added a file left history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    Unread(Unread),
    DeliveryGone(SurrogateText),
}

impl From<Unread> for Stop {
    fn from(unread: Unread) -> Stop {
        Stop::Unread(unread)
    }
}

fn short(sha: &str) -> &str {
    &sha[..sha.len().min(12)]
}
