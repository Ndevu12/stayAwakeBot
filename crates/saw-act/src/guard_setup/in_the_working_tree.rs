//! Writes a planned gate into a repository's working tree for the operator to review.

use std::path::Path;

use saw_git::Git;
use saw_git::submodules::recorded_submodules;
use saw_model::gate::{SetupPlan, SetupResult};

use super::workflow_file::write_below;

/// Write the plan's workflows into the working tree. Gives what came of it.
pub fn write_workflow(git: &Git, repo: &Path, plan: SetupPlan) -> SetupResult {
    match write_below(repo, &recorded_submodules(git, repo).unwrap_or_default(), &plan) {
        Ok(_) => SetupResult { wrote: true, ..SetupResult::planned(plan) },
        Err(refused) => SetupResult::planned(plan).stopped(refused.said()),
    }
}
