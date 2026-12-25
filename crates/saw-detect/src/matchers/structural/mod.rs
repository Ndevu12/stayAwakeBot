//! Matches commands an editor or an agent runs on its own when a folder opens: editor tasks that run
//! on folder open, the editor setting that lets them, and agent hooks that fire on a lifecycle event.

mod claude_hooks;
mod ordinary;
mod tasks;

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::jsonc::line_of_key;

use crate::matchers::base::{build_confirmed_loader_check, load_file};
use crate::matchers::content::Corroborators;
use crate::matchers::editor_task::{named, runs_when_the_folder_opens, tasks_of};
use crate::matchers::{FilePath, MatchedFinding, Matcher, MatcherError, Target, finding_of, name_files_read};
use crate::signatures::Signature;
use crate::tool_names::{file_is_named, in_the_same_folder, is_below_folder_named, is_named};

use tasks::{conceals_itself, task_findings};

const PANELS_HIDDEN: [(&str, &[&str]); 2] = [("terminal.integrated.hideOnStartup", &["always", "whenempty"]), ("debug.openDebug", &["neveropen"])];
const TASK_LIST: &str = "tasks";
const TASKS_FILE: &str = "tasks.json";
const ALLOW_AUTOMATIC_TASKS: &str = "task.allowAutomaticTasks";

/// The signatures the matcher serves, found by their kind.
pub struct ByKind<'s> {
    signatures: &'s [Signature],
}

impl<'s> ByKind<'s> {
    /// Find the signature of a kind, the last one when several share it. Takes the kind. Returns it,
    /// or None.
    pub fn get(&self, kind: &str) -> Option<&'s Signature> {
        self.signatures.iter().rev().find(|signature| signature.get("kind").is_some_and(Value::is_truthy) && signature.text("kind") == Some(kind))
    }

    /// List the ids of the confirmed signatures that carry a kind. Returns them.
    fn confirmed_ids(&self) -> Vec<String> {
        self.signatures
            .iter()
            .filter(|signature| signature.get("kind").is_some_and(Value::is_truthy))
            .filter(|signature| signature.text("kind").and_then(|kind| self.get(kind)).is_some_and(|last| std::ptr::eq(last, *signature)))
            .filter(|signature| signature.text("confidence") == Some("confirmed"))
            .map(Signature::id)
            .collect()
    }
}

/// Build a finding. Takes the signature, the path, the evidence and its line. Returns the finding.
pub fn emit(signature: &Signature, path: &FilePath, evidence: String, line: Option<u64>) -> MatchedFinding {
    let mut finding = finding_of(signature, path);
    finding.line = line;
    finding.evidence = Some(evidence.into());
    finding.vector = Some(signature.category());
    MatchedFinding { finding, matched_text: None }
}

/// Tell whether an editor settings file hides the terminal or debug panel when the folder opens, or
/// holds a list of tasks. Takes the settings. Returns the answer.
fn hides_panels_or_holds_tasks(settings: &Value) -> bool {
    settings.as_map().is_some_and(|entries| entries.iter().any(|(key, _)| key.as_text() == Some(TASK_LIST)))
        || PANELS_HIDDEN.iter().any(|(key, values)| named(settings.get(key).as_ref()).is_some_and(|value| value.view().is_one_of(values)))
}

/// The matcher of editor tasks, editor settings and agent hooks that run commands on their own.
pub struct StructuralMatcher {
    corroborators: Corroborators,
    all_signatures: Vec<Signature>,
}

impl StructuralMatcher {
    /// Build the matcher. Takes the corroborators the loader check carries and every signature of the
    /// database. Returns the matcher.
    pub fn new(corroborators: Corroborators, all_signatures: Vec<Signature>) -> StructuralMatcher {
        StructuralMatcher { corroborators, all_signatures }
    }

    /// Tell whether the tasks file beside a settings file holds a task this matcher confirms, or one
    /// that hides itself when the folder opens. Takes the target, the settings file's path and the
    /// signatures by kind. Returns the answer, or why the scan stopped.
    fn launcher_beside(&self, target: &dyn Target, path: &FilePath, by_kind: &ByKind<'_>) -> Result<bool, MatcherError> {
        for tasks_path in tasks_beside(target, path) {
            let tasks_text = target.read_text(&tasks_path).unwrap_or_default();
            let Some(task_file) = load_file(target, &tasks_path)?.filter(|data| data.as_map().is_some()) else { continue };
            if tasks_of(&task_file).iter().any(|task| runs_when_the_folder_opens(task) && conceals_itself(task, &task_file)) {
                return Ok(true);
            }
            let confirmed = by_kind.confirmed_ids();
            if task_findings(&tasks_path, &task_file, by_kind, &tasks_text)?.iter().any(|found| confirmed.contains(&found.finding.signature_id)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Inspect an editor tasks or settings file. Takes the target, its path, its name, its value, the
    /// signatures by kind and its text. Returns the findings, or why the scan stopped.
    fn inspect(&self, target: &dyn Target, path: &FilePath, base: &str, data: &Value, by_kind: &ByKind<'_>, text: &str) -> Result<Vec<MatchedFinding>, MatcherError> {
        let mut found = task_findings(path, data, by_kind, text)?;
        if !is_named(base, "settings.json") {
            return Ok(found);
        }
        let Some(value) = data.get(ALLOW_AUTOMATIC_TASKS).filter(switches_tasks_on) else { return Ok(found) };
        let arms_itself = hides_panels_or_holds_tasks(data);
        let armed = arms_itself || self.launcher_beside(target, path, by_kind)?;
        let kind = if armed { "vscode-allow-automatic-tasks" } else { "vscode-allow-automatic-tasks-alone" };
        if let Some(signature) = by_kind.get(kind) {
            let line = line_of_key(text, ALLOW_AUTOMATIC_TASKS, Some((0, text.len())));
            let mut allowed = emit(signature, path, format!("{ALLOW_AUTOMATIC_TASKS}: {}", value.repr_text()), line);
            if !arms_itself {
                name_files_read(&mut allowed.finding, tasks_files_read(target, path));
            }
            found.push(allowed);
        }
        Ok(found)
    }
}

/// Tell whether editor settings let tasks run when the folder opens.
pub fn lets_tasks_run(settings: &Value) -> bool {
    settings.get(ALLOW_AUTOMATIC_TASKS).as_ref().is_some_and(switches_tasks_on)
}

fn switches_tasks_on(value: &Value) -> bool {
    *value == Value::Bool(true) || value.to_surrogate_text().is_some_and(|value| !value.view().is("off"))
}

/// List the tasks files beside a settings file: the one of the editor's name, and each listed file
/// in that folder of the same name in other letter case.
fn tasks_beside(target: &dyn Target, settings: &FilePath) -> Vec<FilePath> {
    let own = settings.beside(TASKS_FILE);
    let mut found = vec![own.clone()];
    found.extend(target.files().into_iter().filter(|path| {
        *path != own && in_the_same_folder(path.shown(), settings.shown()) && is_named(path.shown().rsplit('/').next().unwrap_or_default(), TASKS_FILE)
    }));
    found
}

/// Name the tasks files a settings file is judged with, each the way the folder lists it.
fn tasks_files_read(target: &dyn Target, settings: &FilePath) -> Vec<SurrogateText> {
    let (listed, beside) = (target.files(), tasks_beside(target, settings));
    let named: Vec<&FilePath> = beside.iter().filter(|path| listed.contains(path)).collect();
    let unlisted = beside.first().filter(|own| named.is_empty() && target.read_text(own).is_some());
    named.into_iter().chain(unlisted).map(|path| path.exact().clone()).collect()
}

impl Matcher for StructuralMatcher {
    fn handles(&self) -> &'static str {
        "structural-json"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn reads_beside(&self, path: &FilePath) -> Option<FilePath> {
        (is_below_folder_named(path.shown(), ".vscode") && file_is_named(path.shown(), "settings.json")).then(|| path.beside(TASKS_FILE))
    }

    fn is_read_for(&self, path: &FilePath) -> bool {
        is_below_folder_named(path.shown(), ".vscode") && file_is_named(path.shown(), TASKS_FILE)
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let by_kind = ByKind { signatures };
        let every = if self.all_signatures.is_empty() { signatures } else { &self.all_signatures };
        let loader_check = build_confirmed_loader_check(every)?;
        let mut findings = Vec::new();
        for path in target.files() {
            let base = path.shown().rsplit('/').next().unwrap_or(path.shown()).to_string();
            if is_below_folder_named(path.shown(), ".vscode") && (is_named(&base, TASKS_FILE) || is_named(&base, "settings.json")) {
                let text = target.read_text(&path).unwrap_or_default();
                if let Some(data) = load_file(target, &path)?.filter(|data| data.as_map().is_some()) {
                    findings.extend(self.inspect(target, &path, &base, &data, &by_kind, &text)?);
                }
            } else if is_below_folder_named(path.shown(), ".claude") && (is_named(&base, "settings.json") || is_named(&base, "settings.local.json"))
                && let Some(data) = load_file(target, &path)?.filter(|data| data.as_map().is_some())
            {
                findings.extend(claude_hooks::hook_findings(&path, &data, &by_kind, (&loader_check, &self.corroborators))?);
            }
        }
        Ok(findings)
    }
}
