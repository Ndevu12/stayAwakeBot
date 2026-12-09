//! Matches the package scripts an editor task runs when its folder opens: each is read from every
//! `package.json` in the repository that defines it and checked like the task's own command.

mod script_names;

use saw_utils::data_value::Value;
use saw_utils::jsonc::load_jsonc;

use crate::matchers::base::{ContentCheck, build_confirmed_loader_check};
use crate::matchers::content::Corroborators;
use crate::matchers::editor_task::{runs_when_the_folder_opens, text};
use crate::matchers::payload_command::runs_a_payload;
use crate::matchers::{MatchedFinding, Matcher, MatcherError, Target, finding_of};
use crate::signatures::Signature;

pub use script_names::{scripts_a_line_runs, task_scripts};

const KIND: &str = "vscode-task-runs-payload-script";
const MOST_HOPS: u32 = 4;

/// Read a JSON-with-comments file of the target. Takes the target and the path. Returns the value,
/// None for text that is not such a document, or the error main's reader raises.
pub fn load_file(target: &dyn Target, path: &str) -> Result<Option<Value>, MatcherError> {
    load_jsonc(&target.read_text(path).unwrap_or_default()).map_err(|error| MatcherError::Unreadable { path: path.to_string(), error: error.into() })
}

/// List the tasks a task file holds. Takes the file's value. Returns each task that is a mapping.
pub fn tasks_of(task_file: &Value) -> Vec<Value> {
    match task_file.get("tasks") {
        Some(Value::List(items)) => items.iter().filter(|task| task.as_map().is_some()).collect(),
        Some(task @ Value::Map(_)) => vec![task],
        _ => Vec::new(),
    }
}

/// List the font tools every signature names. Takes the signatures. Returns their names in lower case.
pub fn font_tools_of(signatures: &[Signature]) -> Vec<String> {
    let mut tools = Vec::new();
    for signature in signatures {
        match signature.get("font_tools") {
            Some(Value::List(items)) => tools.extend(items.iter().map(|name| name.display_text().to_lowercase())),
            Some(Value::Text(names)) => tools.extend(names.chars().map(|name| name.to_lowercase().collect::<String>())),
            _ => {}
        }
    }
    tools
}

/// What one task file's folder-open tasks are judged against.
struct Judging<'a> {
    packages: Vec<(String, Value)>,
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
fn package_scripts(target: &dyn Target, files: &[String]) -> Result<Vec<(String, Value)>, MatcherError> {
    let mut found = Vec::new();
    for path in files {
        if path.rsplit('/').next() != Some("package.json") || format!("/{path}").contains("node_modules/") {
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
fn judge(at: usize, tasks: &[Value], task_file: &Value, tasks_path: &str, judging: &Judging<'_>) -> Result<Vec<MatchedFinding>, MatcherError> {
    let task = &tasks[at];
    let mut found = Vec::new();
    let mut seen: Vec<(String, String)> = Vec::new();
    let mut pending: std::collections::VecDeque<(String, u32)> = task_scripts(at, tasks, task_file, 0).into_iter().map(|name| (name, 0)).collect();
    while let Some((name, hops)) = pending.pop_front() {
        for script in [format!("pre{name}"), name.clone(), format!("post{name}")] {
            for (package_path, scripts) in &judging.packages {
                let Some(command) = text(scripts.get(&script).as_ref()) else { continue };
                let key = (package_path.clone(), script.clone());
                if seen.contains(&key) {
                    continue;
                }
                seen.push(key);
                if runs_a_payload(&command, judging.loader_check, &judging.font_tools)? {
                    let label = task.get("label").map_or_else(|| "?".to_string(), |label| label.display_text());
                    let shown: String = command.chars().take(90).collect();
                    let mut finding = finding_of(judging.signature, package_path);
                    finding.evidence = Some(format!("task '{label}' in {tasks_path} runs '{script}': {shown}"));
                    finding.vector = Some(judging.signature.category());
                    finding.also_reads = vec![tasks_path.to_string()];
                    found.push(MatchedFinding { finding, matched_text: None });
                }
                if hops < MOST_HOPS {
                    pending.extend(scripts_a_line_runs(&command).into_iter().map(|nested| (nested, hops + 1)));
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
        let task_files: Vec<&String> =
            files.iter().filter(|path| (format!("/{path}").contains("/.vscode/") && path.ends_with("/tasks.json")) || *path == ".vscode/tasks.json").collect();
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
