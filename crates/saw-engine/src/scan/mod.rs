//! Scans one local target the planner names as main's worker does: reads it, runs the matchers
//! that answer about a target of its shape, judges what they find, and adds what the target owes
//! the operator.

mod disclosures;

use std::fs;
use std::path::PathBuf;

use saw_detect::matchers::Target;
use saw_detect::signatures::Signatures;
use saw_platform::programs::git::waiting::is_git_directory;
use saw_utils::data_value::Value;

pub use disclosures::{anchored_segments, notes_for, unsure_reason};

use crate::examiner::checkout::CHECKED_OUT_ONLY;
use crate::examiner::examine::examine;
use crate::examiner::folder::{Folder, exact_name};
use crate::examiner::local::{GitAccess, LocalTarget};
use crate::examiner::matchers::MatcherSet;
use crate::examiner::stored_tree::StoredTree;
use crate::judge::{Judgement, judge};
use crate::planner::{LocalPlanner, PlannedTarget};
use crate::policy::ScanOptions;

/// The matchers that answer about a file entry, which run for a target naming one file beside
/// the ones that read files one by one.
const ANSWER_ABOUT_ONE_FILE: [&str; 2] = ["symlink", "dependency-audit"];

/// The matcher that asks git about the tree, left out for a folder that is not a repository.
const ASKS_GIT_ABOUT_THE_TREE: &str = "git-history";

/// What main says when a history read fails, here for a scan that asks for one the engine does
/// not read yet.
const HISTORY_UNREAD: &str = "History could not be read (NotImplementedError), so whether this repository still stores a \
                              payload is UNKNOWN, not no.";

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
}

impl LocalScan<'_> {
    /// Scan one target. Takes the target and the name it is shown by. Returns the judgement.
    pub fn scan(&self, planned: &PlannedTarget, display: &str) -> Judgement {
        let target = self.target_of(planned, display);
        let nothing_to_read = !planned.is_repo()
            && !target.files().iter().any(|name| target.folder().path_of(name).is_some_and(|path| holds_content(&path)));
        let chosen = self.signatures.only(|name| self.runs_on(name, planned));
        let mut judged = judge(examine(&target, self.matchers, &chosen), self.allowlist, &chosen.every_signature());
        if self.date_findings {
            target.date(&mut judged);
        }
        if planned.is_repo() && !planned.names_one_file() && self.options.history {
            judged.drop_notes_starting_with(CHECKED_OUT_ONLY);
            judged.add_notes([HISTORY_UNREAD.to_string()]);
        }
        if nothing_to_read && judged.findings().is_empty() {
            judged.nothing_was_read();
        } else if let Some(why) = unsure_reason(planned, self.signatures) {
            judged.unsure(why);
        }
        judged.add_notes(notes_for(planned, &target.folder().gaps().left_out()));
        judged
    }

    /// Build the reading of a target: its folder, narrowed to the files it names, read from the
    /// files HEAD holds for a repository with no working tree. Takes the target and its name.
    /// Returns the reading.
    fn target_of(&self, planned: &PlannedTarget, display: &str) -> LocalTarget<'_> {
        let within = planned.within.as_ref().map(|within| within.to_string_lossy().into_owned());
        let whole = Folder::new(planned.root.clone(), display.to_string(), within.clone(), self.options);
        let folder = match &planned.include_only {
            Some(names) => whole.narrowed_to(names.iter().map(|name| exact_name(name)).collect()),
            None => whole,
        };
        let mut target = LocalTarget::new(folder, self.options, self.home.clone(), self.git);
        if planned.names_one_file() {
            target = target.naming_one_file();
        }
        if !planned.is_repo() {
            target = target.not_a_repository();
        }
        match self.git {
            Some(access) if self.reads_the_stored_tree(planned) => {
                target.reading_the_stored_tree(StoredTree::new(&planned.root, access.git, access.pass, within, self.options))
            }
            _ => target,
        }
    }

    /// Tell whether a target is read from the files HEAD holds: a git directory git takes as
    /// bare or gives no answer about. Takes the target. Returns the answer.
    fn reads_the_stored_tree(&self, planned: &PlannedTarget) -> bool {
        !planned.names_one_file() && is_git_directory(&planned.root) && self.planner.is_bare_repository(&planned.root) != Some(false)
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
