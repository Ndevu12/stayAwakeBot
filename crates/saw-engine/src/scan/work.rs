//! Measures the work a local target holds before it is read: the files its reading lists, their
//! size on disk, and the commits its references reach.

use std::fs;

use saw_detect::matchers::Target;
use saw_git::history::GitRepo;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::LocalScan;
use super::progress::TargetWork;
use crate::planner::PlannedTarget;

/// The workers that read one target.
const ONE_WORKER: u64 = 1;

impl LocalScan<'_> {
    /// Measure the work a target holds, from the target and the name it is shown by.
    pub fn work_of(&self, planned: &PlannedTarget, display: &SurrogateText) -> TargetWork {
        let reading = self.target_of(planned, display, self.reading_of(planned));
        let files = reading.files();
        let bytes = files
            .iter()
            .filter_map(|name| reading.folder().path_of(name))
            .filter_map(|path| fs::symlink_metadata(path).ok())
            .filter(|found| found.file_type().is_file())
            .map(|found| found.len())
            .sum();
        let commits = match self.git {
            Some(access) if planned.is_repo() => GitRepo::new(planned.history_folder(), access.git, access.pass).commits_every_reference_reaches(),
            _ => 0,
        };
        TargetWork { files: files.len() as u64, bytes, commits, workers: ONE_WORKER }
    }
}
