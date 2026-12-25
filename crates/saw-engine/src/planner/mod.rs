//! The planner: turns a request into the subjects to examine. Names the local targets the paths and
//! globs of a request reach, and the scope each one answers about.

mod bare_run;
mod coverage;
mod discovery;
mod named;
mod repository;
mod resolve;
mod shell_folder;
mod target;

use std::path::PathBuf;

use saw_git::{Git, Pass};
use saw_platform::deadline::Deadline;

use crate::policy::ScanOptions;

pub use bare_run::{bare_run_targets, no_repository_in};
pub use discovery::Discovered;
pub use resolve::LocalPlan;
pub use shell_folder::from_the_shells_folder;
pub use target::{ChangesSince, HeldApart, PlannedTarget, RepositoryRevision, SettingsOf, TargetKey, TargetKind};

/// Plans the local targets of a request: asks git about folders, expands `~` to the home folder
/// and decides what the reading of each target covers.
pub struct LocalPlanner<'a> {
    git: &'a Git,
    pass: Option<&'a Pass>,
    home: PathBuf,
    options: ScanOptions,
    deadline: Deadline,
    always_found: Vec<PathBuf>,
    judges_what_no_repository_holds: bool,
}

impl<'a> LocalPlanner<'a> {
    /// Build the planner. Takes the git to ask, the pass it asks within or none, the home folder `~`
    /// names and the scan's options. Returns the planner.
    pub fn new(git: &'a Git, pass: Option<&'a Pass>, home: PathBuf, options: &ScanOptions) -> LocalPlanner<'a> {
        LocalPlanner { git, pass, home, options: options.clone(), deadline: Deadline::none(), always_found: Vec::new(), judges_what_no_repository_holds: false }
    }

    /// Stop the planner's folder walks at a deadline.
    pub fn until(self, deadline: Deadline) -> LocalPlanner<'a> {
        LocalPlanner { deadline, ..self }
    }

    /// Find these repositories, their links followed, in a folder walk even inside a folder the options leave out.
    pub fn always_finding(self, always_found: Vec<PathBuf>) -> LocalPlanner<'a> {
        LocalPlanner { always_found, ..self }
    }

    /// Plan a folder named by its path with the files in it that no repository below it holds, beside those repositories.
    pub fn judging_what_no_repository_holds(self) -> LocalPlanner<'a> {
        LocalPlanner { judges_what_no_repository_holds: true, ..self }
    }
}
