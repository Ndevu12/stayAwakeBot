//! The planner: turns a request into the subjects to examine. Names the local targets the paths and
//! globs of a request reach, and the scope each one answers about.

mod bare_run;
mod discovery;
mod named;
mod repository;
mod resolve;
mod target;

use std::collections::BTreeSet;
use std::path::PathBuf;

use saw_git::{Git, Pass};
use saw_platform::deadline::Deadline;

use crate::policy::ScanOptions;

pub use bare_run::{bare_run_targets, no_repository_in};
pub use discovery::Discovered;
pub use resolve::LocalPlan;
pub use target::{ChangesSince, PlannedTarget, RepositoryRevision, TargetKey, TargetKind};

/// Plans the local targets of a request: asks git about folders, expands `~` to the home folder
/// and leaves out the folder names a scan leaves out.
pub struct LocalPlanner<'a> {
    git: &'a Git,
    pass: Option<&'a Pass>,
    home: PathBuf,
    left_out: BTreeSet<String>,
    deadline: Deadline,
}

impl<'a> LocalPlanner<'a> {
    /// Build the planner. Takes the git to ask, the pass it asks within or none, the home folder `~`
    /// names and the scan's options. Returns the planner.
    pub fn new(git: &'a Git, pass: Option<&'a Pass>, home: PathBuf, options: &ScanOptions) -> LocalPlanner<'a> {
        LocalPlanner { git, pass, home, left_out: options.exclude_dirs.clone(), deadline: Deadline::none() }
    }

    /// Stop the planner's folder walks at a deadline.
    pub fn until(self, deadline: Deadline) -> LocalPlanner<'a> {
        LocalPlanner { deadline, ..self }
    }
}
