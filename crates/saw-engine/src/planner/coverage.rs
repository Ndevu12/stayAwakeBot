//! Decides what the reading of a planned target covers, asking git what a repository holds.

use std::path::Path;

use saw_git::tracked_content::tracked_content;

use super::{LocalPlanner, PlannedTarget};
use crate::policy::Coverage;

impl LocalPlanner<'_> {
    /// Decide what the reading of a target covers: everything in a copy of a commit, what git says
    /// a repository holds, else by the folder names.
    pub fn coverage_of(&self, planned: &PlannedTarget) -> Coverage {
        let judged_apart = planned.repositories_apart.iter().filter_map(|repository| repository.strip_prefix(&planned.root).ok().map(Path::to_path_buf)).collect();
        self.reading_of(planned).leaving_out(judged_apart)
    }

    fn reading_of(&self, planned: &PlannedTarget) -> Coverage {
        if planned.stands_for.is_some() || planned.names_tracked_files() {
            return Coverage::of_a_commit(&self.options);
        }
        if !planned.is_repo() {
            return Coverage::by_name(&self.options);
        }
        Coverage::by_git_answer(&self.options, tracked_content(self.git, self.pass, &planned.root))
    }
}
