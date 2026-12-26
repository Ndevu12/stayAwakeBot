//! Runs a GitHub command in a copy's working tree and reads what it changed there.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use saw_platform::env::{GOVERN_ACTIVATION, environment_key};
use saw_platform::programs::{self, Invocation};

use super::printed_text;
use super::reproduce::Holding;
use super::result::{Ending, Replayed, read_result};
use crate::handed_over::{HANDED_OVER_TO, handing_over_from_saw};
use crate::unchecked_path::leave_out_checking_folders;
use crate::{Git, real_program};

pub const GH_NOT_FOUND: &str = "gh was not found";
pub const GH_DID_NOT_FINISH: &str = "the GitHub command did not finish";
const GH_TIMEOUT: Duration = Duration::from_secs(180);

/// Run a gh command with these arguments in a copy's working tree, and read what it changed.
pub fn replay_gh(git: &Git, holding: &Holding, args: &[String]) -> Replayed {
    read_result(git, holding, run_gh(git, &holding.work, args))
}

/// Run the real gh, found on the operator's PATH, in a working tree.
fn run_gh(git: &Git, work: &Path, args: &[String]) -> Ending {
    let said = |text: &str| Ending { output: (String::new(), text.to_string()), ..Ending::default() };
    let Some(program) = real_program("gh", &saw_platform::own_search_path::with_program_path(&git.inherited, &[])) else { return said(GH_NOT_FOUND) };
    let mut environment = unchecked(&git.inherited);
    if let Some(scripts) = handing_over_from_saw(&program, &environment) {
        environment.insert(HANDED_OVER_TO.into(), scripts);
    }
    let invocation = Invocation { program, args: args.to_vec(), env: environment, cwd: Some(work.to_path_buf()), timeout: GH_TIMEOUT, ..Invocation::default() };
    match programs::run(&invocation) {
        Ok(done) => Ending { finished: done.succeeded(), output: (printed_text(&done.stdout), printed_text(&done.stderr)), ..Ending::default() },
        Err(_) => said(GH_DID_NOT_FINISH),
    }
}

/// Give an environment in which no stand-in checks the git commands gh runs in saw's copy.
fn unchecked(inherited: &BTreeMap<OsString, OsString>) -> BTreeMap<OsString, OsString> {
    let mut environment: BTreeMap<OsString, OsString> = inherited.iter().map(|(name, value)| (environment_key(name), value.clone())).collect();
    for name in GOVERN_ACTIVATION {
        environment.remove(&OsString::from(name));
    }
    leave_out_checking_folders(&mut environment);
    environment
}
