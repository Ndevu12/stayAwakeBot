//! Tells whether everything a hidden folder-open task runs is an ordinary command: one plain call of a
//! tool the signature lists, or an editor task type with no command of its own.

use std::sync::LazyLock;

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateStr;
use saw_utils::patterns::{Pattern, PatternError};

use super::tasks::changes_what_a_name_runs;
use crate::matchers::command_shape::compiled;
use crate::matchers::editor_task::{command_lines, command_text, has_key, text};
use crate::matchers::payload_command::plain_call;
use crate::signatures::Signature;

const MOST_DEPENDENCY_HOPS: u32 = 4;
const EXTENSION_INSTALL: &str = "--install-extension";
const EDITOR_RUN_KEYS: [&str; 3] = ["script", "task", "tsconfig"];
const NPM_TASK_PREFIX: &str = "npm: ";

static MARKETPLACE_EXTENSION: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"\A[A-Za-z0-9][\w-]*\.[\w-]+(?:@[\w.+-]+)?\Z"));

/// List the members of a signature field read like a set. Takes the field. Returns its items, the
/// characters of a text, the keys of a mapping, none for an empty or missing field.
fn members(field: Option<Value>) -> Vec<Value> {
    match field.filter(Value::is_truthy) {
        Some(Value::List(items)) | Some(Value::Set(items)) => items.iter().collect(),
        Some(Value::Map(entries)) => entries.iter().map(|(key, _)| key).collect(),
        Some(Value::Text(text)) => text.chars().map(|ch| Value::Text(ch.to_string())).collect(),
        _ => Vec::new(),
    }
}

/// The ordinary tools a signature lists, each with its subcommands, and the editor task types.
pub struct OrdinaryCommands {
    tools: Vec<(String, Vec<Value>)>,
    editor_types: Vec<Value>,
}

impl OrdinaryCommands {
    /// Read the ordinary commands a signature lists. Takes the signature. Returns them, none for no
    /// signature.
    pub fn of(signature: Option<&Signature>) -> OrdinaryCommands {
        let mut tools: Vec<(String, Vec<Value>)> = Vec::new();
        if let Some(Value::Map(entries)) = signature.and_then(|signature| signature.get("ordinary_commands")) {
            for (tool, subcommands) in entries.iter() {
                let name = tool.display_text().to_lowercase();
                let subcommands = members(Some(subcommands));
                match tools.iter_mut().find(|(known, _)| *known == name) {
                    Some(entry) => entry.1 = subcommands,
                    None => tools.push((name, subcommands)),
                }
            }
        }
        let editor_types = members(signature.and_then(|signature| signature.get("editor_task_types")).cloned());
        OrdinaryCommands { tools, editor_types }
    }

    /// Tell whether the signature lists no ordinary tool. Returns the answer.
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// Tell whether a task or a dependency names an editor task type and what it runs. Takes it.
    /// Returns the answer.
    fn editor_run(&self, scope: &Value) -> bool {
        scope.get("type").is_some_and(|kind| self.editor_types.contains(&kind)) && EDITOR_RUN_KEYS.iter().any(|key| has_key(scope, key))
    }

    /// Tell whether a command line is one plain call of an ordinary tool with a listed subcommand, an
    /// extension install naming only marketplace extensions. Takes the line. Returns the answer, or why
    /// a search stopped.
    fn ordinary_command(&self, line: SurrogateStr<'_>) -> Result<bool, PatternError> {
        let Some(words) = plain_call(line)? else { return Ok(false) };
        let Some((_, subcommands)) = self.tools.iter().find(|(tool, _)| words[0].view().is(tool)) else { return Ok(false) };
        if !subcommands.is_empty() && !words.get(1).is_some_and(|word| subcommands.iter().any(|listed| listed.to_surrogate_text().as_ref() == Some(word))) {
            return Ok(false);
        }
        if !words.get(1).is_some_and(|word| word.view().is(EXTENSION_INSTALL)) {
            return Ok(true);
        }
        for word in &words[2..] {
            if !(compiled(&MARKETPLACE_EXTENSION)?.is_full_match_text(word.view())? && !word.view().lowercase().view().ends_with(".vsix")) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Tell whether everything a task runs is ordinary: each command line one plain call of an ordinary
/// tool, or an editor task type with no command of its own, and every task it depends on the same.
/// Takes the task's position, the file's tasks, the file, the ordinary commands and how many
/// dependencies deep it sits. Returns the answer, or why a search stopped.
pub fn runs_only_ordinary_commands(at: usize, tasks: &[Value], task_file: &Value, ordinary: &OrdinaryCommands, hops: u32) -> Result<bool, PatternError> {
    let task = &tasks[at];
    let unreadable_command = task.get("command").filter(|written| *written != Value::Null).is_some_and(|written| command_text(Some(&written)).is_none());
    if changes_what_a_name_runs(task, task_file) || unreadable_command {
        return Ok(false);
    }
    let lines = command_lines(task, task_file);
    for line in &lines {
        if !ordinary.ordinary_command(line.view())? {
            return Ok(false);
        }
    }
    let depends: Vec<Value> = match task.get("dependsOn") {
        Some(Value::List(items)) => items.iter().collect(),
        Some(single @ (Value::Text(_) | Value::TextWithSurrogates(_) | Value::Map(_))) => vec![single],
        _ => Vec::new(),
    };
    if (lines.is_empty() && !ordinary.editor_run(task) && depends.is_empty()) || hops >= MOST_DEPENDENCY_HOPS {
        return Ok(false);
    }
    for dependency in &depends {
        if dependency.as_map().is_some() {
            if !ordinary.editor_run(dependency) {
                return Ok(false);
            }
            continue;
        }
        if text(Some(dependency)).is_some_and(|label| label.view().starts_with(NPM_TASK_PREFIX)) {
            continue;
        }
        let other = (0..tasks.len()).find(|other| *other != at && tasks[*other].get("label").as_ref() == Some(dependency));
        match other {
            Some(other) if runs_only_ordinary_commands(other, tasks, task_file, ordinary, hops + 1)? => {}
            _ => return Ok(false),
        }
    }
    Ok(true)
}
