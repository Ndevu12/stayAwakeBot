//! Runs `saw fix` on local repositories: the policy, each repository's fix prepared and judged through the engine's own scan, the closing tally and the document `--json` asks for.

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_act::fix::{EngineReads, FixParts, remediation_record, signature_parts};
use saw_act::remediator::{FixStatus, fix_local_in_order, fix_status, fix_tally};
use saw_domains::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::ScanSession;
use saw_platform::deadline::Deadline;
use saw_platform::env::Environment;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_utils::json::writing::{Style, to_string};
use saw_utils::local_time::Now;
use serde_json::json;

use super::amend::{amend_header, amend_named, amend_option_refusal};
use super::services::{ErrorLines, LocalFix, header};
use crate::arguments::Parsed;

const REFUSED: u8 = 2;
const NOT_PORTED: u8 = 3;
const HOST_NOTE: &str = "Host note: saw fix cleans repositories, not this machine. Before you change any password or token, run `saw audit`: changing them first can set off code that deletes your files.";

/// What a `saw fix` run needs from the process: its environment, its start, and the auditors the scan may run.
pub struct FixRun<'a> {
    pub environment: &'a Environment,
    pub now: Now,
    pub auditors: Arc<dyn AuditorPrograms>,
}

/// Run a `saw fix` command line, giving the status it ends with.
pub fn run(parsed: &Parsed, needs: &FixRun<'_>) -> u8 {
    match fixed(parsed, needs) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("saw fix: the command did not complete. OSError: {error}");
            4
        }
    }
}

fn fixed(parsed: &Parsed, needs: &FixRun<'_>) -> io::Result<u8> {
    let positionals: Vec<String> = parsed.list("paths").iter().chain(parsed.list("extra_paths")).cloned().collect();
    let remote = parsed.flag("remote") || !parsed.list("user").is_empty() || !parsed.list("org").is_empty();
    let amending = positionals.first().map(String::as_str) == Some("amend");
    if amending && let Some(refusal) = amend_option_refusal(parsed) {
        eprintln!("{refusal}");
        return Ok(REFUSED);
    }
    if remote && !amending {
        eprintln!("saw: this command is not yet available in this build");
        return Ok(NOT_PORTED);
    }
    if parsed.flag("remove_foreign") {
        eprintln!("note: --remove-foreign is deprecated and ignored; a confirmed wholly-foreign file is removed by default");
    }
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
    let (markers, fingerprints) = signature_parts(&policy).map_err(io::Error::other)?;
    let options = policy.options();
    let keep: Vec<String> = options.keep_dirs.iter().cloned().collect();
    let exclude_dirs: BTreeSet<String> = options.exclude_dirs.clone();
    let reads = EngineReads { run: &run, scratch: session.scratch() };
    let stamp = saw_utils::local_time::iso_text(&needs.now).chars().take(19).collect::<String>().replace([':', 'T'], "-");
    let parts = FixParts {
        git: session.git(),
        scratch: session.scratch(),
        reads: &reads,
        markers: &markers,
        fingerprints: &fingerprints,
        exclude_dirs: &exclude_dirs,
        keep: &keep,
        max_file_bytes: u64::try_from(options.max_file_bytes).unwrap_or(0),
        environment: needs.environment,
        stamp: &stamp,
    };
    let configured = policy.configured_local_targets().map(<[String]>::to_vec).unwrap_or_default();
    let services = LocalFix { run: &run, parts: &parts, configured, working_folder };
    eprintln!("{}", if amending { amend_header(&needs.now) } else { header(&needs.now) });
    eprintln!();
    if amending {
        let closed = amend_named(&services, &positionals[1..], parsed.flag("remote"), HOST_NOTE);
        for reason in session.release() {
            eprintln!("saw: left behind {reason}");
        }
        return Ok(closed.unwrap_or_else(|| {
            eprintln!("saw: this command is not yet available in this build");
            NOT_PORTED
        }));
    }
    let branches = parsed.list("branch").to_vec();
    let outcomes = fix_local_in_order(&services, &ErrorLines, &positionals, parsed.flag("pr"), &branches, true);
    if parsed.flag("json") {
        let results: Vec<serde_json::Value> = outcomes.iter().map(|outcome| remediation_record(&outcome.repository, outcome.verdict.as_ref(), &[])).collect();
        let document = json!({"results": results, "schema_version": 1});
        let mut out = io::stdout().lock();
        writeln!(out, "{}", to_string(&document, Style::INDENTED).map_err(io::Error::other)?)?;
    }
    for reason in session.release() {
        eprintln!("saw: left behind {reason}");
    }
    if outcomes.is_empty() {
        return Ok(0);
    }
    eprintln!("{}", fix_tally(&outcomes));
    eprintln!("{HOST_NOTE}");
    Ok(match fix_status(&outcomes) {
        FixStatus::Incomplete => REFUSED,
        FixStatus::Findings => 1,
        FixStatus::Clean => 0,
    })
}
