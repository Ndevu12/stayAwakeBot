//! What `saw fix amend` finds in a repository's past commits: the confirmed payload versions, where
//! each is repaired, what still carries them and what could not be read.

mod beside_another;
mod committed_scan;
mod linked_files;
mod past_commits;
mod payload_versions;
mod placement;
mod reach;
mod stored;
mod versions_read;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;

use saw_engine::scan::HeldTogether;
use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::pushed::Introduced;
use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;

pub use committed_scan::{CommittedFiles, add_file_findings, committed_scan};
pub use linked_files::{ByEveryName, LinkedFiles, StoredEnd};
pub use past_commits::{past_versions, read_other_refs, read_past_commits};
pub use payload_versions::{arrived_versions, every_copy, merge_payload, payload_blobs};
pub use placement::{Placing, code_loader_repair, place_history_findings, repair_checks};
pub use reach::{branches_carrying_any, committed_anywhere, reached_from, same_checkout};
pub use stored::{PathCheck, carries_in, holds, judged, naming_unread, payload_left, stored_entry, stored_text};
pub use versions_read::{PAST_VERSIONS, PAST_VERSIONS_READ, REWRITTEN_VERSIONS, confirmed_versions, note_decided, partly_read_reasons, rewrite_boundary, scan_versions};

/// One stored version: its path and blob id.
pub type Version = (SurrogateText, String);

/// Tells whether another step decides about a version, by its path and blob id.
pub type Skip<'s> = &'s dyn Fn(&SurrogateText, &str) -> bool;

/// How a file is made clean in place: whether its text carries the payload, and the cleaned text.
pub struct Repair<'a> {
    pub carries: Option<Box<dyn Fn(&str) -> bool + 'a>>,
    pub corrector: Option<Box<dyn Fn(&str) -> Option<String> + 'a>>,
}

/// What one scan of stored versions with the payload matchers found: each finding with the place in
/// the versions it came from, the paths not read, read only in part, kept outside git, and run as programs.
#[derive(Debug, Clone, Default)]
pub struct VersionsScanned {
    pub findings: Vec<(Finding, Option<usize>)>,
    /// What could not be read.
    pub unread: BTreeSet<String>,
    pub in_part: BTreeSet<String>,
    pub outside_git: BTreeSet<String>,
    /// The paths among `partly_read` that run as programs.
    pub runnable: BTreeSet<String>,
}

/// Scans one batch of stored versions, each path once, with the payload matchers alone.
pub trait VersionScan {
    /// Scan the batch's versions of the repository at `repo`, its report naming it `display`.
    fn scan(&self, repo: &Path, display: &str, versions: &[Introduced]) -> VersionsScanned;

    /// Name the files the scan reads to judge the one at a path, each listed one in other letter case too, none for a scan that judges each file alone.
    fn read_beside(&self, _path: &SurrogateText, _listed: &BTreeSet<SurrogateText>) -> BTreeSet<SurrogateText> {
        BTreeSet::new()
    }

    /// Tell whether the scan reads another file to judge the one at a path.
    fn is_judged_beside(&self, path: &SurrogateText) -> bool {
        !self.read_beside(path, &BTreeSet::new()).is_empty()
    }

    /// Pair each version with those one of the commits holds beside it, given the paths listed, none for a scan that judges each file alone.
    fn held_together(&self, _repo: &Path, _versions: &[Introduced], _listed: &BTreeSet<SurrogateText>, _commits: &[String]) -> HeldTogether {
        HeldTogether::default()
    }
}

/// The repository whose history is read, how it is shown and the scan that judges its versions.
pub struct Reading<'a> {
    pub git: &'a Git,
    pub repo: &'a Path,
    pub objects: &'a GitRepo<'a>,
    pub display: &'a str,
    pub scan: &'a dyn VersionScan,
}

/// What reading the versions in a rewrite's history found.
#[derive(Default)]
pub struct HistoryPayloads<'a> {
    /// Each confirmed whole-file version, with the commits that add it.
    pub take_out: BTreeMap<Version, BTreeSet<String>>,
    /// Each path repaired in place, with its repair.
    pub excise: BTreeMap<SurrogateText, Rc<Repair<'a>>>,
    /// The versions either step repairs.
    pub repaired: BTreeSet<Version>,
    /// The confirmed versions no step repairs, named for the operator.
    pub manual: Vec<String>,
    /// The versions `manual` names.
    pub named: BTreeSet<Version>,
    /// The versions read.
    pub judged: BTreeSet<Version>,
    /// The versions an earlier read judged, not read again.
    pub judged_before: BTreeSet<Version>,
    /// The versions found malicious.
    pub confirmed: BTreeSet<Version>,
    /// The stored files the confirmed versions were read from through links.
    pub linked: LinkedFiles,
    /// The commits read, with their parents.
    pub region: BTreeMap<String, Vec<String>>,
    pub unread: Vec<String>,
    /// The paths read only in part or kept outside git.
    pub partly_read: BTreeSet<String>,
    pub runnable: BTreeSet<String>,
    /// The count of submodule versions read past.
    pub submodules: usize,
    /// The confirmed blobs only other refs and checkouts reach.
    pub on_other_refs: BTreeSet<String>,
    /// The number of versions a bounded read stopped at, or 0.
    pub cut_at: usize,
}

impl HistoryPayloads<'_> {
    /// Name a version for the operator to recover by hand, once whatever number of findings it raises.
    pub fn name_for_recovery(&mut self, file: &SurrogateText, commit: &str) {
        let named = format!("{} in {}", file.with_surrogates_replaced(), &commit[..commit.len().min(12)]);
        if !self.manual.contains(&named) {
            self.manual.push(named);
        }
    }
}
