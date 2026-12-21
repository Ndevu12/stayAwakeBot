//! Scans the files a commit records, written out exactly as stored, in a plain folder.

use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::Path;

use saw_git::working_tree::stored_files::write_stored_files;
use saw_model::scan_report::ScanResult;
use saw_platform::files::path_text;

use super::run::LocalRun;
use crate::planner::{PlannedTarget, TargetKind};

/// What the scratch folder holding the files is for.
const PURPOSE: &str = "the files a commit records";

impl LocalRun<'_> {
    /// Scan the files a commit records in a repository, written out exactly as stored into a plain
    /// folder shown by the repository's path. None when they could not be written out.
    pub fn committed_files(&self, repo: &Path, commit: &str) -> Option<ScanResult> {
        let folder = self.scratch.new_dir(PURPOSE, None).ok()?;
        let shown = path_text(repo).with_surrogates_replaced();
        let planned = PlannedTarget::whole(folder.clone(), TargetKind::Directory);
        let scanned = catch_unwind(AssertUnwindSafe(|| write_stored_files(self.git, self.scratch, repo, commit, &folder).then(|| self.scan_target_as(&planned, &shown))));
        self.scratch.release_path(&folder);
        scanned.unwrap_or_else(|carried| resume_unwind(carried))
    }
}
