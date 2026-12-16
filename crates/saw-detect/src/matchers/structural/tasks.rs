//! Judges the tasks of an editor tasks file: a task that runs when its folder opens, whether it hides
//! itself or runs only ordinary commands, and a task that runs a font file.

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText, joined};
use saw_utils::jsonc::{line_of_entry, object_spans};
use saw_utils::patterns::PatternError;

use super::ordinary::{OrdinaryCommands, runs_only_ordinary_commands};
use super::{ByKind, emit};
use crate::matchers::editor_task::{command_lines, command_text, command_texts, has_key, hidden_from_the_task_list};
use crate::matchers::editor_task::{keeps_its_terminal_out_of_sight, runs_when_the_folder_opens, tasks_of};
use crate::matchers::payload_command::{font_tools_of, may_run_a_font};
use crate::matchers::{FilePath, MatchedFinding};

const PLATFORMS: [&str; 3] = ["osx", "linux", "windows"];

/// Tell whether a task or its file sets the environment or the shell its commands run with, on any
/// platform. Takes the task and the task file. Returns the answer.
pub fn changes_what_a_name_runs(task: &Value, task_file: &Value) -> bool {
    [task, task_file].into_iter().any(|scope| {
        std::iter::once(Some(scope.clone())).chain(PLATFORMS.iter().map(|platform| scope.get(platform))).any(|part| {
            part.and_then(|part| part.get("options"))
                .filter(|options| options.as_map().is_some())
                .is_some_and(|options| has_key(&options, "env") || has_key(&options, "shell"))
        })
    })
}

/// Tell whether a task keeps itself out of sight. Takes the task and the task file. Returns true when
/// it is left out of the task list, or on some platform its terminal does not come forward or does
/// not show the command.
pub fn conceals_itself(task: &Value, task_file: &Value) -> bool {
    hidden_from_the_task_list(task) || keeps_its_terminal_out_of_sight(task, task_file)
}

/// Find the first command line of a task that names a font file and is not one plain call of a font
/// tool, a command the editor cannot read counting in its written form. Takes the task, the task file
/// and the font tools' names. Returns the line, None for none, or why a search stopped.
fn font_named_by(task: &Value, task_file: &Value, font_tools: &[String]) -> Result<Option<SurrogateText>, PatternError> {
    let mut lines = command_lines(task, task_file);
    if let Some(written) = task.get("command").filter(|written| *written != Value::Null)
        && command_text(Some(&written)).is_none()
    {
        lines.push(SurrogateText::from(written.display_text()));
    }
    let lifts = !changes_what_a_name_runs(task, task_file);
    for line in lines {
        if may_run_a_font(line.view(), font_tools, lifts)? {
            return Ok(Some(line));
        }
    }
    Ok(None)
}

/// Tell whether a command line is a command alone or the command and then a space. Takes the line
/// and the command. Returns the answer.
fn built_from(matched: SurrogateStr<'_>, command: &SurrogateText) -> bool {
    let followed = joined([command.view(), SurrogateStr::Text(" ")], "");
    matched.points().eq(command.view().points()) || matched.starts_with(followed.view())
}

/// Find the line of the command a task's command line was built from. Takes the file text, the task,
/// its span and the command line. Returns the line, or None for a command outside the span.
fn command_line(text: &str, task: &Value, span: Option<(usize, usize)>, matched: SurrogateStr<'_>) -> Option<u64> {
    let mut commands: Vec<SurrogateText> = Vec::new();
    for command in command_texts(Some(task)) {
        if !commands.contains(&command) {
            commands.push(command);
        }
    }
    commands.sort_by_key(|command| std::cmp::Reverse(command.view().point_count()));
    let key = SurrogateText::Text("command".to_string());
    commands
        .iter()
        .filter(|command| built_from(matched, command))
        .find_map(|command| line_of_entry(text, &key, command, span))
}

/// Find the line of a task's runOn value. Takes the file text, the task and its span. Returns the
/// line, or None for a value outside the span.
fn run_on_line(text: &str, task: &Value, span: Option<(usize, usize)>) -> Option<u64> {
    let key = SurrogateText::Text("runOn".to_string());
    let from_options = task.get("runOptions").filter(|options| options.as_map().is_some()).and_then(|options| options.get("runOn"));
    if let Some(run_on) = from_options.and_then(|run_on| run_on.to_surrogate_text()) {
        return line_of_entry(text, &key, &run_on, span);
    }
    task.get("runOn").and_then(|run_on| run_on.to_surrogate_text()).and_then(|run_on| line_of_entry(text, &key, &run_on, span))
}

/// Judge each task of a tasks file. Takes the file's path, its value, the signatures by kind and its
/// text. Returns the findings, or why a search stopped.
pub fn task_findings(path: &FilePath, data: &Value, by_kind: &ByKind<'_>, text: &str) -> Result<Vec<MatchedFinding>, PatternError> {
    let runs_font = by_kind.get("vscode-task-runs-font");
    let font_tools = runs_font.map(|signature| font_tools_of(std::slice::from_ref(signature))).unwrap_or_default();
    let ordinary = OrdinaryCommands::of(by_kind.get("vscode-task-hidden-ordinary"));
    let tasks = tasks_of(data);
    let spans = object_spans(text, "tasks");
    let mut found = Vec::new();
    for (at, task) in tasks.iter().enumerate() {
        let span = spans.get(at).copied();
        if runs_when_the_folder_opens(task) {
            let kind = if !conceals_itself(task, data) {
                "vscode-task-autorun-visible"
            } else if !ordinary.is_empty() && runs_only_ordinary_commands(at, &tasks, data, &ordinary, 0)? {
                "vscode-task-hidden-ordinary"
            } else {
                "vscode-task-autorun"
            };
            if let Some(signature) = by_kind.get(kind) {
                let label = task.get("label").map_or_else(|| "?".to_string(), |label| label.display_text());
                found.push(emit(signature, path, format!("task '{label}' runOn=folderOpen"), run_on_line(text, task, span)));
            }
        }
        let font_line = font_named_by(task, data, &font_tools)?;
        if let (Some(line), Some(signature)) = (font_line, runs_font) {
            let shown: String = line.with_surrogates_replaced().chars().take(90).collect();
            found.push(emit(signature, path, shown, command_line(text, task, span, line.view())));
        }
    }
    Ok(found)
}
