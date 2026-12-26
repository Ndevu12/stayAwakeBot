//! `saw govern prepare`: the command line it accepts, and the check it runs for one incoming update.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_domains::govern::classify_document::written;
use saw_domains::govern::held::{LET_IN, details};
use saw_domains::govern::held_commands::keep_for_let_in;
use saw_domains::govern::prepare::{PrepareNeeds, PrepareRequest, prepare};
use saw_domains::govern::status::StatusRecords;
use saw_engine::policy::signature_words;
use saw_engine::records::Records;
use saw_git::command_typing::folders_named::folders_a_command_names;
use saw_git::command_typing::typed_command::take_environment;
use saw_model::documents::govern::{Decision, GovernDocument, GovernField};
use saw_model::finding::Finding;
use saw_platform::clock;
use saw_platform::env::Environment;
use saw_platform::own_search_path::with_program_path;
use saw_platform::programs::ExitCode;
use saw_platform::programs::auditors::{AUDITOR_TIME_LIMIT, SystemAuditors};
use saw_platform::sandbox::Sandbox;
use saw_platform::search_paths::SearchRules;
use saw_present::scan_output::described;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::local_time::iso_text;

use super::Answered;
use super::let_in::environment_variables;
use crate::arguments::{Command, Count, Opt, Parsed, Positional};
use crate::commands::shared_options;
use crate::commands::hook::show_status::account_git;

const DID_NOT_RUN: u8 = 4;

/// Check one incoming update and print the `govern` document. Gives prepare's exit.
pub fn run(parsed: &Parsed) -> ExitCode {
    answered(parsed).printed()
}

/// Check one incoming update. Gives the `govern` document and prepare's exit.
pub fn answered(parsed: &Parsed) -> Answered {
    let raw = parsed.list("args");
    let args: Vec<String> = if raw.first().map(String::as_str) == Some("--") { raw[1..].to_vec() } else { raw.to_vec() };
    let process = environment_variables();
    let (left, taken) = take_environment(&process);
    let environment = Environment::from_os_variables(Environment::from_process().os_variables().iter().filter(|(name, _)| left.contains_key(&name.to_string_lossy().into_owned())).map(|(name, value)| (name.clone(), value.clone())));
    let (repo, into, tool) = (parsed.text("repo").unwrap_or("."), parsed.text("into").unwrap_or_default(), parsed.text("tool").unwrap_or("git"));
    let named = folders_a_command_names(&std::env::current_dir().unwrap_or_default(), &args, &process);
    let command_folders: Vec<&Path> = std::iter::once(Path::new(repo)).chain(named.iter().map(PathBuf::as_path)).collect();
    let environment = Environment::from_os_variables(with_program_path(environment.os_variables(), &command_folders));
    let Ok(now) = clock::now() else { return Answered { document: None, code: DID_NOT_RUN } };
    let words = signature_words();
    let describe = |finding: &Finding| described(&words, &finding.signature_id, &finding.category, &finding.description).to_string();
    let request = PrepareRequest {
        repo,
        into,
        tool,
        args: &args,
        config: parsed.text("config"),
        deadline: parsed.text("deadline").and_then(|seconds| seconds.parse().ok()),
        command_environment: &taken,
        brings_no_files: parsed.flag("brings_no_files"),
    };
    let needs = PrepareNeeds { environment: &environment, now, auditors: Arc::new(SystemAuditors::new(&environment, &SearchRules::for_this_process(&environment), AUDITOR_TIME_LIMIT)), describe: &describe };
    let (mut fields, code) = prepare(&request, &needs);
    let command: Vec<String> = std::iter::once(tool.to_string()).chain(args.iter().cloned()).collect();
    let ran_in = std::fs::canonicalize(std::env::current_dir().unwrap_or_default()).unwrap_or_default();
    let mut kept = false;
    if let Ok(git) = account_git(&environment) {
        if parsed.flag("no_one_to_ask") {
            kept = keep_held_command(&environment, &git, Path::new(repo), &mut fields, &command, &ran_in, &iso_text(&now), &process);
        }
        let sandbox = Sandbox::new(environment.clone());
        let stores = sandbox.stores();
        let records_folder = stores.records_folder();
        let records = Records::new(&records_folder, &git);
        let status = StatusRecords { records: &records, folder: stores.govern_status() };
        let document = GovernDocument(fields.clone());
        let read = loads(&written(&document)).unwrap_or(Value::Null);
        let findings = read.get("scan").and_then(|scan| scan.get("results")).and_then(|results| results.as_list().and_then(|list| list.iter().next()))
            .and_then(|first| first.get("findings")).and_then(|found| found.as_list().map(|list| list.iter().collect::<Vec<Value>>())).unwrap_or_default();
        let steps = fields.iter().find_map(|field| if let GovernField::NextSteps(steps) = field { Some(steps.clone()) } else { None }).unwrap_or_default();
        status.add_held_details(Path::new(repo), details(&findings, &command, &ran_in, &steps, kept));
    }
    Answered::of(fields, code)
}

/// Keep a held update's command for `saw govern let-in` when its decision offers to let it in, and
/// name the command that does in the decision. Tells whether it was kept.
#[allow(clippy::too_many_arguments)]
fn keep_held_command(environment: &Environment, git: &saw_git::Git, repo: &Path, fields: &mut [GovernField], command: &[String], ran_in: &PathBuf, at: &str, variables: &std::collections::HashMap<String, String>) -> bool {
    for field in fields.iter_mut() {
        if let GovernField::Decision(Decision::Held(decision)) = field
            && decision.choices.iter().any(|choice| choice == LET_IN)
        {
            decision.let_in_later = keep_for_let_in(environment, git, repo, command, ran_in, at, variables);
            return decision.let_in_later.is_some();
        }
    }
    false
}

/// Return the `govern prepare` command.
pub fn command() -> Command {
    Command {
        name: "prepare",
        help: Some("carry an incoming update into the holding directory and scan it"),
        description: "Carry out the incoming command so its result exists only in the holding directory, scan what arrived with the operator's allowlist, and print the verdict. The open folder is not changed, and nothing from the incoming repository runs.",
        examples: &[
            ("saw govern prepare --repo . --into D --tool git -- pull", "check a pull"),
        ],
        options: vec![
            Opt::flag(&["--json"], "json", "machine-readable output"),
            Opt::value(&["--repo"], "repo", None, "the open folder").required(),
            Opt::value(&["--into"], "into", None, "the holding directory saw owns").required(),
            Opt::value(&["--tool"], "tool", None, "which tool the command is").choosing(&["gh", "git"]).required(),
            Opt::value(&["-c", "--config"], "config", None, "your config, never the repository's"),
            Opt::flag(&["--brings-no-files"], "brings_no_files", "the stand-in reads the command as one that brings no files"),
            Opt::flag(&["--no-one-to-ask"], "no_one_to_ask", "the command ran where no one can be asked: a held update's command is kept for saw govern let-in"),
            shared_options::progress(),
            shared_options::deadline("stop the check after SECONDS; an unfinished check is left to the user to decide"),
        ],
        positionals: vec![Positional::new("args", Count::Rest).explained("the operator's arguments, after --")],
        ..Command::default()
    }
}
