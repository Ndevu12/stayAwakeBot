//! Matches the package scripts an editor task runs when its folder opens: each is read from every
//! `package.json` in the repository that defines it and checked like the task's own command.

mod script_names;

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText, SurrogateTextBuilder, joined};

use crate::matchers::base::{ContentCheck, build_confirmed_loader_check, load_file};
use crate::matchers::content::Corroborators;
use crate::matchers::editor_task::{runs_when_the_folder_opens, tasks_of, text};
use crate::matchers::payload_command::{font_tools_of, runs_a_payload};
use crate::matchers::{FilePath, MatchedFinding, Matcher, MatcherError, Target, finding_of, name_files_read};
use crate::signatures::Signature;
use crate::tool_names::{file_is_named, is_below_folder_named};

pub use script_names::{scripts_a_line_runs, task_scripts};

const KIND: &str = "vscode-task-runs-payload-script";
const MOST_HOPS: usize = 4;

/// What one task file's folder-open tasks are judged against.
struct Judging<'a> {
    packages: Vec<(FilePath, Value)>,
    loader_check: (&'a ContentCheck, &'a Corroborators),
    font_tools: Vec<String>,
    signature: &'a Signature,
}

/// The matcher of package scripts folder-open tasks run.
pub struct TaskPackageScriptMatcher {
    corroborators: Corroborators,
    all_signatures: Vec<Signature>,
}

impl TaskPackageScriptMatcher {
    /// Build the matcher. Takes the corroborators the loader check carries and every signature of the
    /// database. Returns the matcher.
    pub fn new(corroborators: Corroborators, all_signatures: Vec<Signature>) -> TaskPackageScriptMatcher {
        TaskPackageScriptMatcher { corroborators, all_signatures }
    }
}

/// List each `package.json` outside installed packages with its scripts. Takes the target and its
/// files. Returns the paths with their scripts, or the error main's reader raises.
fn package_scripts(target: &dyn Target, files: &[FilePath]) -> Result<Vec<(FilePath, Value)>, MatcherError> {
    let mut found = Vec::new();
    for path in files {
        if !file_is_named(path.shown(), "package.json") || format!("/{}", path.shown()).contains("node_modules/") {
            continue;
        }
        if let Some(scripts) = load_file(target, path)?.and_then(|data| data.get("scripts")).filter(|scripts| scripts.as_map().is_some()) {
            found.push((path.clone(), scripts));
        }
    }
    Ok(found)
}

/// Judge one folder-open task: each package script it runs, the scripts those run in turn, and npm's
/// pre and post scripts. Takes the task's position, the file's tasks, the file, its path and what it
/// is judged against. Returns a finding for each script whose command runs a payload.
fn judge(at: usize, tasks: &[Value], task_file: &Value, tasks_path: &FilePath, judging: &Judging<'_>) -> Result<Vec<MatchedFinding>, MatcherError> {
    let task = &tasks[at];
    let mut found = Vec::new();
    let mut seen: Vec<(FilePath, SurrogateText)> = Vec::new();
    // Each script still to look up, with the manifest of each script that led to it.
    let mut pending: std::collections::VecDeque<(SurrogateText, Vec<&FilePath>)> = task_scripts(at, tasks, task_file, 0).into_iter().map(|name| (name, Vec::new())).collect();
    while let Some((name, through)) = pending.pop_front() {
        let prefixed = |prefix: &'static str| joined([SurrogateStr::Text(prefix), name.view()], "");
        for script in [prefixed("pre"), name.clone(), prefixed("post")] {
            for (package_path, scripts) in &judging.packages {
                let Some(command) = text(scripts.get_by(script.view()).as_ref()) else { continue };
                let key = (package_path.clone(), script.clone());
                if seen.contains(&key) {
                    continue;
                }
                seen.push(key);
                if runs_a_payload(command.view(), judging.loader_check, &judging.font_tools)? {
                    let label = task.get("label").map_or_else(|| "?".to_string(), |label| label.display_text());
                    let shown: String = command.with_surrogates_replaced().chars().take(90).collect();
                    let mut finding = finding_of(judging.signature, package_path);
                    let script_shown = script.with_surrogates_replaced();
                    let mut evidence = SurrogateTextBuilder::with_capacity(tasks_path.shown().len() + shown.len() + 32);
                    evidence.push_str(&format!("task '{label}' in "));
                    evidence.push_view(tasks_path.exact().view());
                    evidence.push_str(&format!(" runs '{script_shown}': {shown}"));
                    finding.evidence = Some(evidence.finish());
                    finding.vector = Some(judging.signature.category());
                    name_files_read(&mut finding, std::iter::once(&tasks_path).chain(&through).map(|file| file.exact().clone()));
                    finding.dated_with = vec![tasks_path.exact().clone()];
                    found.push(MatchedFinding { finding, matched_text: None });
                }
                if through.len() < MOST_HOPS {
                    let through: Vec<&FilePath> = through.iter().copied().chain([package_path]).collect();
                    pending.extend(scripts_a_line_runs(command.view()).into_iter().map(|nested| (nested, through.clone())));
                }
            }
        }
    }
    Ok(found)
}

impl Matcher for TaskPackageScriptMatcher {
    fn handles(&self) -> &'static str {
        "task-package-script"
    }

    fn partitionable(&self) -> bool {
        false
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let Some(signature) = signatures.iter().find(|signature| signature.text("kind") == Some(KIND)) else { return Ok(Vec::new()) };
        let every = if self.all_signatures.is_empty() { signatures } else { &self.all_signatures };
        let loader_check = build_confirmed_loader_check(every)?;
        let font_tools = font_tools_of(every);
        let files = target.files();
        let task_files: Vec<&FilePath> = files
            .iter()
            .filter(|path| is_below_folder_named(path.shown(), ".vscode") && file_is_named(path.shown(), "tasks.json"))
            .collect();
        if task_files.is_empty() {
            return Ok(Vec::new());
        }
        let judging = Judging { packages: package_scripts(target, &files)?, loader_check: (&loader_check, &self.corroborators), font_tools, signature };
        let mut findings = Vec::new();
        for tasks_path in task_files {
            let Some(task_file) = load_file(target, tasks_path)?.filter(|data| data.as_map().is_some()) else { continue };
            let tasks = tasks_of(&task_file);
            for at in 0..tasks.len() {
                if runs_when_the_folder_opens(&tasks[at]) {
                    findings.extend(judge(at, &tasks, &task_file, tasks_path, &judging)?);
                }
            }
        }
        Ok(findings)
    }
}
