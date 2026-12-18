//! Runs a GitHub command in a copy's working tree and reads what it changed there.

use std::path::Path;
use std::time::Duration;

use saw_platform::env::Environment;
use saw_platform::programs::on_path::program_on_path;
use saw_platform::programs::{self, Invocation};

use super::printed_text;
use super::reproduce::Holding;
use super::result::{Ending, Replayed, read_result};
use crate::Git;

pub const GH_NOT_FOUND: &str = "gh was not found";
pub const GH_DID_NOT_FINISH: &str = "the GitHub command did not finish";
const GH_TIMEOUT: Duration = Duration::from_secs(180);

/// Run a gh command with these arguments in a copy's working tree, and read what it changed.
pub fn replay_gh(git: &Git, holding: &Holding, args: &[String]) -> Replayed {
    read_result(git, holding, run_gh(git, &holding.work, args))
}

/// Run gh, found in the absolute folders of the operator's PATH, in a working tree.
fn run_gh(git: &Git, work: &Path, args: &[String]) -> Ending {
    let said = |text: &str| Ending { output: (String::new(), text.to_string()), ..Ending::default() };
    let environment = Environment::from_os_variables(git.inherited.clone());
    let Some(program) = program_on_path("gh", &environment) else { return said(GH_NOT_FOUND) };
    let invocation = Invocation { program, args: args.to_vec(), env: git.inherited.clone(), cwd: Some(work.to_path_buf()), timeout: GH_TIMEOUT, ..Invocation::default() };
    match programs::run(&invocation) {
        Ok(done) => Ending { finished: done.succeeded(), output: (printed_text(&done.stdout), printed_text(&done.stderr)), ..Ending::default() },
        Err(_) => said(GH_DID_NOT_FINISH),
    }
}
