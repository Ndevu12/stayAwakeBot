//! Runs `saw fix` on local repositories or across GitHub ones: the policy, each repository's fix prepared and judged through the engine's own scan, the closing tally and the document `--json` asks for.

use std::collections::BTreeSet;
use std::cell::RefCell;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_engine::examiner::checkout::kept_copies::proven;
use saw_git::repository_queries::RepositoryQueries;
use saw_act::fix::arrival_questions::Asking;
use saw_act::fix::{DependencyChooser, EngineReads, FixEngine, FixParts, remediation_record};
use saw_act::remediator::{FixStatus, fix_local, fix_status, fix_tally};
use saw_domains::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::ScanSession;
use saw_platform::deadline::Deadline;
use saw_platform::env::Environment;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_utils::json::writing::{Style, to_string};
use saw_utils::local_time::Now;
use serde_json::json;

use saw_platform::env::process_environment;
use saw_platform::network::{self, Request};
use saw_present::live_output::environment_asked;
use saw_platform::terminal::{columns, supports_color};
use saw_ui::live_output::{LiveOutputAsked, live_output_on};

use super::amend::{amend_header, amend_named, amend_option_refusal};
use super::choices_made::ChoicesMade;
use super::json_questions::JsonQuestions;
use super::terminal_questions::TerminalQuestions;
use super::pull_request::submitted;
use super::remote::fix_remote;
use super::services::{ErrorLines, LocalFix, header};
use crate::arguments::Parsed;
use crate::commands::remote_sweep::SweepReach;
use crate::commands::remote_targets::NamedOnLine;
use crate::commands::scan::github_sign_in;

const REFUSED: u8 = 2;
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
        switches: Switches { jobs: jobs_asked(parsed), ..Switches::default() },
    });
    for notice in &resolution.notices {
        eprintln!("{notice}");
    }
    let Some(policy) = resolution.policy else { return Ok(REFUSED) };
    let session = ScanSession::open(needs.environment.clone(), &policy, needs.now, Deadline::none(), Arc::clone(&needs.auditors))?;
    let run = session.local_run(&policy, false);
    let engine = FixEngine::open(&session, &policy).map_err(io::Error::other)?;
    let options = policy.options();
    let keep: Vec<SurrogateText> = options.keep_dirs.iter().map(SurrogateText::from).collect();
    let exclude_dirs: BTreeSet<String> = options.exclude_dirs.clone();
    let reads = EngineReads { run: &run };
    let stamp = saw_utils::local_time::iso_text(&needs.now).chars().take(19).collect::<String>().replace([':', 'T'], "-");
    let max_file_bytes = u64::try_from(options.max_file_bytes).unwrap_or(0);
    let settings = engine.settings.taker(session.git(), max_file_bytes);
    let chooser = DependencyChooser::default();
    let questions = asking(parsed.text("ask") == Some("jsonl"), remote, needs.environment).map(RefCell::new);
    let resolver: Option<Asking<'_>> = questions.as_ref().map(|questions| questions as Asking<'_>);
    let parts = FixParts {
        git: session.git(),
        scratch: session.scratch(),
        reads: &reads,
        judge: &engine.judge,
        markers: &engine.markers,
        fingerprints: &engine.fingerprints,
        exclude_dirs: &exclude_dirs,
        keep: &keep,
        max_file_bytes,
        environment: needs.environment,
        stamp: &stamp,
        settings: &settings,
        chooser: &chooser,
        resolver,
        proven_copies: &|root| proven(&RepositoryQueries::new(session.git(), None, root), root),
    };
    let configured = policy.configured_local_targets().map(<[String]>::to_vec).unwrap_or_default();
    eprintln!("{}", if amending { amend_header(&needs.now) } else { header(&needs.now) });
    eprintln!();
    let asked = LiveOutputAsked { on: false, off: parsed.flag("no_stream") };
    let on_a_terminal = io::stderr().is_terminal();
    let environment = needs.environment.clone();
    let lines = ErrorLines {
        live: live_output_on(asked, environment_asked(needs.environment), on_a_terminal),
        colour: supports_color(needs.environment, on_a_terminal),
        width: std::sync::Arc::new(move || columns(&environment)),
    };
    if amending {
        let services = LocalFix { run: &run, session: &session, policy: &policy, parts: &parts, configured, working_folder, opened: std::cell::RefCell::default() };
        let closed = amend_named(&services, &lines, &positionals[1..], parsed.flag("remote"), HOST_NOTE, needs.now);
        for reason in session.release() {
            eprintln!("saw: left behind {reason}");
        }
        return Ok(closed);
    }
    let workers = jobs_asked(parsed).map_or_else(|| std::thread::available_parallelism().map_or(1, usize::from), |count| usize::try_from(count).unwrap_or(1));
    let outcomes = if remote {
        let entries = process_environment();
        let transport = |request: &Request| network::fetch(request, &entries);
        let sign_in = github_sign_in(needs.environment, &transport, needs.now);
        let reach = SweepReach { fetch: &transport, git: session.git(), scratch: session.scratch(), environment: needs.environment, accounts: policy.github_accounts(), sign_in };
        let named = NamedOnLine { slugs: &positionals, users: parsed.list("user"), orgs: parsed.list("org") };
        let attended = io::stdin().is_terminal() && io::stderr().is_terminal() && !needs.environment.is_ci();
        let submit = |clone: &Path, slug: &str, token: Option<&str>, spin: bool| submitted(&transport, &parts, clone, slug, token, None, spin);
        fix_remote(&reach, &named, &submit, &lines, workers, attended, &mut io::stderr())?
    } else {
        let services = LocalFix { run: &run, session: &session, policy: &policy, parts: &parts, configured, working_folder, opened: std::cell::RefCell::default() };
        fix_local(&services, &lines, &positionals, parsed.flag("pr"), parsed.list("branch"), workers, resolver.is_some())
    };
    if parsed.flag("json") {
        let made: Vec<serde_json::Value> = questions.as_ref().filter(|_| outcomes.len() == 1).map(|questions| questions.borrow().made().to_vec()).unwrap_or_default();
        let results: Vec<serde_json::Value> = outcomes.iter().map(|outcome| remediation_record(&outcome.repository, outcome.verdict.as_ref(), &made)).collect();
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

/// The operator's answers for a local run: a program's with `--ask=jsonl`, else a person's on a terminal outside CI, else none.
fn asking(jsonl: bool, remote: bool, environment: &Environment) -> Option<ChoicesMade<'static>> {
    if remote {
        return None;
    }
    if jsonl {
        return Some(ChoicesMade::new(Box::new(JsonQuestions::new(io::stdin().lock(), io::stderr()))));
    }
    let attended = io::stdin().is_terminal() && io::stderr().is_terminal() && !environment.is_ci();
    attended.then(|| ChoicesMade::new(Box::new(TerminalQuestions::new(io::stdin().lock(), io::stderr()))))
}

/// Read the count of repositories `-j` asks to fix at once, None for the policy's own.
fn jobs_asked(parsed: &Parsed) -> Option<u64> {
    match parsed.values.get("jobs") {
        Some(crate::arguments::Value::Whole(count)) => count.to_i64().and_then(|count| u64::try_from(count).ok()),
        _ => None,
    }
}
