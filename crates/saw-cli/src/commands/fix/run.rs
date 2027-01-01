//! Runs `saw fix` on local repositories or across GitHub ones: the policy, each repository's fix prepared and judged through the engine's own scan, the closing tally and the document `--json` asks for.

use std::cell::RefCell;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use std::sync::Mutex;

use saw_act::fix::{FixParts, remediation_record};
use saw_act::remediator::{FixStatus, Progress, fix_local, fix_status, fix_tally};
use saw_domains::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use saw_engine::policy::{JudgedRepository, PolicyRequest, Switches, resolve};
use saw_engine::scan::ScanSession;
use saw_platform::deadline::Deadline;
use saw_present::progress_events::{ProgressEvents, covering};
use saw_platform::env::Environment;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::workers::resolve_jobs;
use saw_utils::json::writing::{Style, to_string};
use saw_utils::local_time::Now;
use serde_json::json;

use saw_platform::env::process_environment;
use saw_platform::network::{self, Request};
use saw_platform::terminal::{columns, supports_color};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::amend::{amend_header, amend_named, amend_option_refusal};
use super::choices_made::ChoicesMade;
use super::json_questions::JsonQuestions;
use super::terminal_questions::TerminalQuestions;
use super::pull_request::submitted_from_a_clone;
use super::remote::fix_remote;
use super::kit::FixKit;
use super::services::{ErrorLines, LocalFix, WorkerSource, header};
use crate::arguments::Parsed;
use crate::commands::remote_sweep::SweepReach;
use crate::commands::remote_targets::{NamedOnLine, slugs_of};
use crate::commands::scan::github_sign_in;
use crate::commands::shared_options::live_output_for;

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
    let events_asked = parsed.text("progress").is_some() && !amending(parsed);
    match covering("fix", events_asked, &mut io::stderr(), REFUSED, |events| fixed(parsed, needs, events)) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("saw fix: the command did not complete. OSError: {error}");
            4
        }
    }
}

/// The repositories and folders the line names, `amend` first for a run that replaces commits.
fn named(parsed: &Parsed) -> impl Iterator<Item = &SurrogateText> {
    parsed.paths("paths").iter().chain(parsed.paths("extra_paths"))
}

fn amending(parsed: &Parsed) -> bool {
    named(parsed).next().is_some_and(|first| first.view().is("amend"))
}

fn fixed(parsed: &Parsed, needs: &FixRun<'_>, events: &ProgressEvents<'_>) -> io::Result<u8> {
    let positionals: Vec<SurrogateText> = named(parsed).cloned().collect();
    let remote = parsed.flag("remote") || !parsed.list("user").is_empty() || !parsed.list("org").is_empty();
    let amending = amending(parsed);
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
        named_config: parsed.path("config"),
        installed_with: installed_with.as_deref(),
        working_folder: &working_folder,
        acts_on: "the current repository",
        switches: Switches { jobs: jobs_asked(parsed), without_test_signatures: true, ..Switches::default() },
    });
    for notice in &resolution.notices {
        eprintln!("{notice}");
    }
    let Some(policy) = resolution.policy else { return Ok(REFUSED) };
    let session = ScanSession::open(needs.environment.clone(), &policy, needs.now, Deadline::none(), Arc::clone(&needs.auditors))?;
    let kit = FixKit::open(&session, &policy).map_err(io::Error::other)?;
    let stamp = saw_utils::local_time::branch_stamp(&needs.now);
    let questions = asking(parsed.text("ask") == Some("jsonl"), remote, needs.environment).map(RefCell::new);
    let workers = resolve_jobs(jobs_asked(parsed).map(|count| i64::try_from(count).unwrap_or(i64::MAX)), usize::MAX);
    let on_a_terminal = io::stderr().is_terminal();
    let environment = needs.environment.clone();
    let lines = ErrorLines {
        live: live_output_for(parsed, needs.environment, on_a_terminal) && !events.enabled(),
        colour: supports_color(needs.environment, on_a_terminal),
        width: std::sync::Arc::new(move || columns(&environment)),
        events: events.enabled().then_some(events),
    };
    lines.line(&if amending { amend_header(&needs.now) } else { header(&needs.now) });
    lines.line("");
    let entries = process_environment();
    let transport = |request: &Request| network::fetch(request, &entries);
    let workers_build_from = WorkerSource { transport: &transport, environment: needs.environment, git: session.git(), bytes: policy.bytes(), now: needs.now, auditors: &needs.auditors, stamp: &stamp };
    let configured = policy.configured_local_targets().map(<[String]>::to_vec).unwrap_or_default();
    if amending {
        let closed = kit.with_parts(needs.environment, &stamp, questions.as_ref(), |parts| {
            let services = LocalFix { run: kit.run(), session: &session, policy: &policy, parts, configured, working_folder, opened: Mutex::default(), workers_build_from, progress: &lines };
            amend_named(&services, &lines, &positionals[1..], parsed.flag("remote"), HOST_NOTE, needs.now)
        });
        for reason in session.release() {
            eprintln!("saw: left behind {reason}");
        }
        return Ok(closed);
    }
    let ended = kit.with_parts(needs.environment, &stamp, questions.as_ref(), |parts| {
        if remote {
            let sign_in = github_sign_in(needs.environment, &transport, needs.now);
            let reach = SweepReach { fetch: &transport, git: session.git(), scratch: session.scratch(), environment: needs.environment, accounts: policy.github_accounts(), sign_in };
            let named = NamedOnLine { slugs: &slugs_of(&positionals), users: parsed.list("user"), orgs: parsed.list("org") };
            let attended = io::stdin().is_terminal() && io::stderr().is_terminal() && !needs.environment.is_ci();
            let submit = |clone: &Path, slug: &str, token: Option<&str>, spin: bool| {
                let own = workers_build_from.own_worker(JudgedRepository::OnGithub(slug))?;
                let act = |parts: &FixParts<'_>| submitted_from_a_clone(&transport, parts, clone, slug, token, &|label, work| lines.step(label, spin, work));
                own.map_or_else(|| Ok(act(parts)), |own| workers_build_from.with_parts(&own, act))
            };
            return fix_remote(&reach, &named, &submit, &workers_build_from, &lines, workers, attended, &mut io::stderr());
        }
        let services = LocalFix { run: kit.run(), session: &session, policy: &policy, parts, configured, working_folder, opened: Mutex::default(), workers_build_from, progress: &lines };
        Ok(fix_local(&services, &lines, &positionals, parsed.flag("pr"), parsed.list("branch"), workers, questions.is_some()))
    })?;
    let stopped = ended.is_none();
    let outcomes = ended.unwrap_or_default();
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
        return Ok(if stopped { REFUSED } else { 0 });
    }
    lines.line(&fix_tally(&outcomes).to_string());
    lines.line(HOST_NOTE);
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
