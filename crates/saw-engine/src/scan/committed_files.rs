//! Scans the files a commit records: exactly as stored in a plain folder, or the way its repository checks them out.

use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::{Path, PathBuf};

use saw_git::working_tree::stored_files::write_stored_files;
use saw_model::scan_report::ScanResult;
use saw_platform::files::path_text;

use super::commit_copy::CommitCopy;
use super::run::LocalRun;
use crate::planner::{PlannedTarget, TargetKind};

/// What the scratch folder holding the files is for.
const PURPOSE: &str = "the files a commit records";

impl LocalRun<'_> {
    /// Scan the files a commit records in a repository, written out exactly as stored into a plain
    /// folder shown by the repository's path. None when they could not be written out.
    pub fn committed_files(&self, repo: &Path, commit: &str) -> Option<ScanResult> {
        let folder = self.scratch.new_dir(PURPOSE, None).ok()?;
        let shown = path_text(repo);
        let planned = PlannedTarget::whole(folder.clone(), TargetKind::Directory);
        let scanned = catch_unwind(AssertUnwindSafe(|| write_stored_files(self.git, self.scratch, repo, commit, &folder).then(|| self.scan_target_as(&planned, &shown))));
        self.scratch.release_path(&folder);
        scanned.unwrap_or_else(|carried| resume_unwind(carried))
    }

    /// Scan some files a checkout of a commit in the repository holds, under the repository's git settings and without its merges.
    /// None when they could not be written out.
    pub fn files_checked_out(&self, repo: &Path, commit: &str, files: Vec<PathBuf>) -> Option<ScanResult> {
        let copy = CommitCopy::written_over(None, self.git, self.scratch, repo, commit)?;
        let planned = copy.in_place_of(&PlannedTarget::whole(repo.to_path_buf(), TargetKind::Repository));
        let scanned = catch_unwind(AssertUnwindSafe(|| planned.map(|planned| self.scan_target_as(&planned.changes_since(commit.to_string(), files, Vec::new()), &path_text(repo)))));
        copy.release(self.scratch);
        scanned.unwrap_or_else(|carried| resume_unwind(carried))
    }
}
