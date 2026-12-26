//! Scans one local target the planner names as main's worker does: reads it, runs the matchers
//! that answer about a target of its shape, judges what they find, and adds what the target owes
//! the operator.

mod against_base;
mod bare_repository;
mod batches;
mod branches;
mod brought_together;
mod commit_copy;
mod copied_links;
mod copied_paths;
mod commit_payloads;
mod committed_files;
mod concurrent;
mod content_confirms;
mod disclosures;
mod one_place_two_names;
mod git_not_run;
mod held_together;
mod history;
mod linked_names;
mod payload_versions;
mod progress;
mod pushed_versions;
mod remote;
mod run;
mod saws_own;
mod session;
mod unknown_bareness;
mod work;

use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use saw_detect::matchers::{FilePath, Target};
use saw_detect::matchers::git_history::CommitPayloads;
use saw_detect::signatures::Signatures;
use saw_git::waiting::is_git_directory;
use saw_platform::deadline::{Deadline, finished_before_deadline};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

pub use against_base::{BaseName, compare_with_base};
pub use batches::{PATHS_PER_BATCH, batches};
pub use brought_together::CommitInRole;
pub use commit_copy::held_apart;
pub use content_confirms::{ContentVerdict, WrittenAs};
pub use disclosures::{anchored_segments, not_read_from_git, notes_for, read_from_git, unsure_reason};
pub use held_together::HeldTogether;
pub use linked_names::{names_tools_read_in, with_names_through_links};
pub use payload_versions::VersionBatch;
pub use progress::{ScanProgress, TargetWork, Unheard};
pub use pushed_versions::{BatchScan, PushedVersion};
pub use remote::{CLONE_FAILED, REMOTE_SOURCE};
pub use run::{DEADLINE_REASON, LocalRun, TargetScan, deadline_before_targets, unscanned};
pub use saws_own::SawsOwn;
pub use session::ScanSession;

use crate::examiner::checkout::CHECKED_OUT_ONLY;
use crate::examiner::examine::examine;
use crate::examiner::folder::{Folder, exact_name};
use crate::examiner::local::{GitAccess, LocalTarget};
use crate::examiner::matchers::MatcherSet;
use crate::examiner::stored_tree::StoredTree;
use crate::judge::{Judgement, judge};
use crate::planner::{LocalPlanner, PlannedTarget};
use crate::policy::ScanOptions;
use copied_paths::CopiedPaths;
use git_not_run::StallMark;
use unknown_bareness::with_the_files_on_disk;

/// The matchers that answer about a file entry, which run for a target naming one file beside
/// the ones that read files one by one.
const ANSWER_ABOUT_ONE_FILE: [&str; 2] = ["symlink", "dependency-audit"];

/// The matcher that asks git about the tree, left out for a folder that is not a repository.
const ASKS_GIT_ABOUT_THE_TREE: &str = "git-history";

/// What every scan of a local target in one run shares.
pub struct LocalScan<'a> {
    pub planner: &'a LocalPlanner<'a>,
    pub options: &'a ScanOptions,
    pub signatures: &'a Signatures,
    pub matchers: &'a MatcherSet,
    pub allowlist: &'a [Value],
    pub home: PathBuf,
    pub git: Option<GitAccess<'a>>,
    pub date_findings: bool,
    /// The deadline the scan stops at.
    pub deadline: Deadline,
}

/// Where a target's files are read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// The files on disk.
    OnDisk,
    /// The files HEAD holds, for a git folder git takes as bare.
    StoredTree,
    /// Both, for a git folder git says nothing about: HEAD's files as main reads them, and the files
    /// on disk, which main does not read.
    StoredTreeAndDisk,
}

impl LocalScan<'_> {
    /// Scan one target. Takes the target and the name it is shown by. Returns the judgement.
    pub fn scan(&self, planned: &PlannedTarget, display: &SurrogateText) -> Judgement {
        match (self.git, self.reading_of(planned)) {
            (Some(access), Reading::StoredTree) => self.scan_bare_repository(planned, display, access),
            (_, reading) => self.scan_reading(planned, planned, display, reading),
        }
    }

    /// Scan the target asked for by reading the one planned in its place, the same one or a copy of its files.
    fn scan_reading(&self, asked: &PlannedTarget, planned: &PlannedTarget, display: &SurrogateText, reading: Reading) -> Judgement {
        let stalls = StallMark::of(self.git.and_then(|access| access.pass));
        let target = self.target_of(planned, display, reading);
        let on_disk = (reading == Reading::StoredTreeAndDisk).then(|| self.target_of(planned, display, Reading::OnDisk));
        let readings: Vec<&LocalTarget<'_>> = std::iter::once(&target).chain(on_disk.as_ref()).collect();
        let nothing_to_read = !planned.is_repo()
            && !readings.iter().any(|read| read.files().iter().any(|name| read.folder().path_of(name).is_some_and(|path| holds_content(&path))));
        let chosen = self.signatures.only(|name| self.runs_on(name, planned));
        let mut evidence = examine(&target, self.matchers, &chosen);
        if let Some(on_disk) = &on_disk {
            evidence = with_the_files_on_disk(evidence, examine(on_disk, self.matchers, &chosen));
        }
        let mut evidence = self.with_shared_places(evidence, &target, planned, display, &chosen);
        if planned.root != asked.root {
            evidence.name_the_repository(&CopiedPaths::new(&planned.root, &asked.root));
        }
        evidence.narrowed_to = asked.narrowed_to();
        evidence.changes_since = planned.changes_since.as_ref().map(|since| since.commit.clone());
        let recorded: BTreeSet<String> = evidence.read_errors.iter().cloned().collect();
        let matchers = evidence.matcher_order.clone();
        let out_of_time = evidence.out_of_time;
        let mut judged = judge(evidence, self.allowlist, &chosen.every_signature());
        let dated = out_of_time || !self.date_findings || finished_before_deadline(|| target.date(&mut judged)).is_some();
        judged.add_unread(stalls.outside_the_matchers(&recorded, &matchers));
        if out_of_time || !dated {
            judged.ran_out_of_time();
            return judged;
        }
        if planned.is_repo() && !planned.names_one_file() && self.options.history {
            judged.drop_notes_starting_with(CHECKED_OUT_ONLY);
            let stored = OnceCell::new();
            let stored_rounds = || stored.get_or_init(|| self.stored_rounds(planned.history_folder())).as_ref();
            let Some(reading) = finished_before_deadline(|| self.history_reading(planned.history_folder(), stored_rounds())) else {
                judged.ran_out_of_time();
                return judged;
            };
            judged.add_notes([reading.text.clone()]);
            if reading.found_payload {
                judged.keep_stored_payload(reading.text);
            }
            let mut found = CommitPayloads::default();
            let finished = finished_before_deadline(|| self.commit_payloads(&target, &chosen, planned.history_folder(), &stored_rounds, &mut found)).is_some();
            commit_payloads::add_to(&mut judged, found, &chosen, self.allowlist);
            if !finished {
                judged.ran_out_of_time();
                return judged;
            }
        }
        let left_out_of_branches = if self.options.branches { self.judge_branches(asked, display, &chosen, &mut judged) } else { BTreeSet::new() };
        if nothing_to_read && judged.findings().is_empty() {
            judged.nothing_was_read();
        } else if let Some(why) = unsure_reason(asked, self.signatures) {
            judged.unsure(why);
        }
        let left_out: BTreeSet<String> = readings.iter().flat_map(|read| read.folder().gaps().left_out()).chain(left_out_of_branches).collect();
        judged.add_notes(notes_for(asked, &left_out));
        judged.add_unread(not_read_from_git(target.held_in_git()));
        judged.add_notes(read_from_git(target.held_in_git()));
        judged.left_out_by_name(left_out);
        judged
    }

    /// Build the reading of a target: its folder, narrowed to the files it names, read from the
    /// files HEAD holds for a reading that holds them. Takes the target, its name and where its
    /// files are read from. Returns the reading.
    fn target_of(&self, planned: &PlannedTarget, display: &SurrogateText, reading: Reading) -> LocalTarget<'_> {
        let whole = Folder::new(planned.root.clone(), display.clone(), planned.within.clone(), self.options).covered_by(self.planner.coverage_of(planned)).also_reading(planned.also_read.clone());
        let folder = match &planned.include_only {
            Some(names) => whole.narrowed_to(names.iter().map(|name| exact_name(name)).collect()),
            None => whole,
        };
        let mut target = LocalTarget::new(folder, self.options, self.home.clone(), self.git).until(self.deadline).with_merge_scope(planned.changes_since.as_ref().map(|since| since.merges.clone()))
            .with_lockfiles_beside(planned.lockfiles_beside.iter().map(|name| FilePath::new(exact_name(name))).collect());
        if planned.names_one_file() {
            target = target.naming_one_file();
        }
        if planned.names_tracked_files() {
            target = target.reading_named_files_only();
        }
        if let Some(git_dir) = &planned.git_dir {
            target = target.tracked_in(git_dir.clone());
        }
        if !planned.is_repo() {
            target = target.not_a_repository();
        }
        if planned.cloned_by_saw.is_some() {
            target = target.without_git_settings();
        }
        if let Some(stands_for) = &planned.stands_for {
            target = target.reading_history_of(stands_for.repository.clone(), stands_for.revision.clone(), stands_for.settings_of.clone()).with_files_held_apart(planned.held_apart.clone());
        }
        match (self.git, reading) {
            (Some(access), Reading::StoredTree | Reading::StoredTreeAndDisk) => {
                target.reading_the_stored_tree(StoredTree::new(&planned.root, access.git, access.pass, planned.within.as_deref().map(exact_name), self.options))
            }
            _ => target,
        }
    }

    /// Tell where a target's files are read from: the files HEAD holds for a git directory git
    /// takes as bare, those and the files on disk for one git gives no answer about, else the files
    /// on disk. A scan that asks no git reads the files on disk. Takes the target. Returns where.
    fn reading_of(&self, planned: &PlannedTarget) -> Reading {
        if self.git.is_none() || planned.names_one_file() || !is_git_directory(&planned.root) {
            return Reading::OnDisk;
        }
        match self.planner.is_bare_repository(&planned.root) {
            Some(false) => Reading::OnDisk,
            Some(true) => Reading::StoredTree,
            None => Reading::StoredTreeAndDisk,
        }
    }

    /// Tell whether a matcher runs on a target of this shape. Takes the matcher's name and the
    /// target. Returns the answer.
    fn runs_on(&self, name: &str, planned: &PlannedTarget) -> bool {
        if planned.names_one_file() {
            return self.matchers.get(name).is_some_and(|matcher| matcher.partitionable() || ANSWER_ABOUT_ONE_FILE.contains(&name));
        }
        planned.is_repo() || name != ASKS_GIT_ABOUT_THE_TREE
    }
}

/// Tell whether an entry is something a scan can read or grade: a regular file or a link. Takes
/// its path. Returns the answer.
fn holds_content(path: &std::path::Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_file() || found.file_type().is_symlink())
}
