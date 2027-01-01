//! Runs `saw discard` on local repositories or across GitHub ones: the policy, each repository's fix branches deleted, and the closing count.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use saw_act::remediator::{Progress, discard_local};
use saw_domains::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::ScanSession;
use saw_platform::deadline::Deadline;

use saw_platform::env::process_environment;
use saw_platform::network::{self, Request};
use saw_platform::terminal::StandardStream;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::remote::discard_remote;
use super::services::LocalDiscard;
use crate::arguments::Parsed;
use crate::commands::fix::{ErrorLines, FixRun};
use crate::commands::remote_sweep::SweepReach;
use crate::commands::remote_targets::{NamedOnLine, slugs_of};
use crate::commands::scan::github_sign_in;
use crate::commands::shared_options::live_output_for;

const REFUSED: u8 = 2;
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
    let remote = parsed.flag("remote") || !parsed.list("user").is_empty() || !parsed.list("org").is_empty();
    let positionals: Vec<SurrogateText> = parsed.paths("paths").iter().chain(parsed.paths("extra_paths")).cloned().collect();
    let working_folder = std::env::current_dir()?;
    let installed_with = recorded_hook_install(&hook_install_record(needs.environment)).and_then(|install| install.config).map(PathBuf::from);
    let resolution = resolve(&PolicyRequest {
        named_config: parsed.path("config"),
        installed_with: installed_with.as_deref(),
        working_folder: &working_folder,
        acts_on: "the current repository",
        switches: Switches { without_test_signatures: true, ..Switches::default() },
    });
    for notice in &resolution.notices {
        eprintln!("{notice}");
    }
    let Some(policy) = resolution.policy else { return Ok(REFUSED) };
    let session = ScanSession::open(needs.environment.clone(), &policy, needs.now, Deadline::none(), Arc::clone(&needs.auditors))?;
    let run = session.local_run(&policy, false);
    let live = live_output_for(parsed, needs.environment, StandardStream::Error.is_terminal());
    let lines = ErrorLines { live, ..ErrorLines::plain() };
    lines.line(&format!("Security discard — {}", saw_utils::local_time::iso_text(&needs.now)));
    lines.line("");
    let discarded = if remote {
        let entries = process_environment();
        let transport = |request: &Request| network::fetch(request, &entries);
        let sign_in = github_sign_in(needs.environment, &transport, needs.now);
        let reach = SweepReach { fetch: &transport, git: session.git(), scratch: session.scratch(), environment: needs.environment, accounts: policy.github_accounts(), sign_in };
        let named = NamedOnLine { slugs: &slugs_of(&positionals), users: parsed.list("user"), orgs: parsed.list("org") };
        discard_remote(&reach, &named, branch, pr, live, &mut io::stderr())?
    } else {
        let configured = policy.configured_local_targets().map(<[String]>::to_vec).unwrap_or_default();
        let services = LocalDiscard { run: &run, git: session.git(), scratch: session.scratch(), environment: needs.environment, configured, working_folder, live };
        discard_local(&services, &lines, &positionals, branch, pr)
    };
    for reason in session.release() {
        eprintln!("saw: left behind {reason}");
    }
    let (count, unfinished) = (discarded.outcomes.len(), discarded.unfinished());
    if count == 0 {
        lines.line("No repositories to discard.");
    } else {
        let left = if unfinished > 0 { format!("; {unfinished} not finished") } else { String::new() };
        lines.line(&format!("\nProcessed {count} repositor{}{left}.", if count == 1 { "y" } else { "ies" }));
    }
    Ok(if discarded.complete { 0 } else { REFUSED })
}
