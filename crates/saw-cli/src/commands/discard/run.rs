//! Runs `saw discard` on local repositories: the policy, each repository's fix branches deleted, and the closing count.

use std::cell::OnceCell;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_act::remediator::discard_local;
use saw_domains::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::ScanSession;
use saw_platform::deadline::Deadline;

use super::services::LocalDiscard;
use crate::arguments::Parsed;
use crate::commands::fix::{ErrorLines, FixRun};

const REFUSED: u8 = 2;
const NOT_PORTED: u8 = 3;
const NOTHING_NAMED: &str = "Nothing to discard: pass --branch (delete the fix branch) and/or --pr (close the fix PR).";

/// Run a `saw discard` command line, giving the status it ends with.
pub fn run(parsed: &Parsed, needs: &FixRun<'_>) -> u8 {
    match discarded(parsed, needs) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("saw discard: the command did not complete. OSError: {error}");
            4
        }
    }
}

fn discarded(parsed: &Parsed, needs: &FixRun<'_>) -> io::Result<u8> {
    let (branch, pr) = (parsed.flag("branch"), parsed.flag("pr"));
    if !(branch || pr) {
        eprintln!("{NOTHING_NAMED}");
        return Ok(REFUSED);
    }
    if parsed.flag("remote") || !parsed.list("user").is_empty() || !parsed.list("org").is_empty() {
        eprintln!("saw: this command is not yet available in this build");
        return Ok(NOT_PORTED);
    }
    let positionals: Vec<String> = parsed.list("paths").iter().chain(parsed.list("extra_paths")).cloned().collect();
    let working_folder = std::env::current_dir()?;
    let installed_with = recorded_hook_install(&hook_install_record(needs.environment)).and_then(|install| install.config).map(PathBuf::from);
    let resolution = resolve(&PolicyRequest {
        named_config: parsed.text("config").map(Path::new),
        installed_with: installed_with.as_deref(),
        working_folder: &working_folder,
        acts_on: "the current repository",
        switches: Switches::default(),
    });
    for notice in &resolution.notices {
        eprintln!("{notice}");
    }
    let Some(policy) = resolution.policy else { return Ok(REFUSED) };
    let session = ScanSession::open(needs.environment.clone(), &policy, needs.now, Deadline::none(), Arc::clone(&needs.auditors))?;
    let run = session.local_run(&policy, false);
    let configured = policy.configured_local_targets().map(<[String]>::to_vec).unwrap_or_default();
    let services = LocalDiscard { run: &run, git: session.git(), scratch: session.scratch(), environment: needs.environment, configured, working_folder, sign_in: OnceCell::new() };
    eprintln!("Security discard — {}", saw_utils::local_time::iso_text(&needs.now));
    eprintln!();
    let outcomes = discard_local(&services, &ErrorLines, &positionals, branch, pr);
    for reason in session.release() {
        eprintln!("saw: left behind {reason}");
    }
    if outcomes.is_empty() {
        eprintln!("No repositories to discard.");
    } else {
        eprintln!("\nProcessed {} repositor{}.", outcomes.len(), if outcomes.len() == 1 { "y" } else { "ies" });
    }
    Ok(0)
}
