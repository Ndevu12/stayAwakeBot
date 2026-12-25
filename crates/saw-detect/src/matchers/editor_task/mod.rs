//! Reads an editor task the way the editor reads it: the names of its settings, the command lines it
//! runs on each platform, and whether it keeps itself out of sight.

mod sight;

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::{SurrogateText, joined};

pub use sight::{hidden_from_the_task_list, keeps_its_terminal_out_of_sight, truthy};

const EDITOR_PLATFORMS: [&str; 3] = ["osx", "linux", "windows"];

/// Give the text a value holds, lone surrogates in place. Takes the value. Returns the text, or None
/// for a value that is not text.
pub fn text(value: Option<&Value>) -> Option<SurrogateText> {
    value.and_then(Value::to_surrogate_text)
}

/// Tell whether a mapping holds a key. Takes the mapping and the key. Returns the answer, false for a
/// value that is not a mapping.
pub fn has_key(scope: &Value, key: &str) -> bool {
    scope.as_map().is_some_and(|entries| entries.iter().any(|(name, _)| name.as_text() == Some(key)))
}

/// Give a task setting's name in lower case. Takes the value. Returns the name, or None when the value
/// is not text.
pub fn named(value: Option<&Value>) -> Option<SurrogateText> {
    text(value).map(|name| name.view().lowercase())
}

/// Give the text of a command or an argument, written as text, a list of texts or a quoted value.
/// Takes the value. Returns the text, or None when there is none.
pub fn command_text(value: Option<&Value>) -> Option<SurrogateText> {
    let inner = match value {
        Some(Value::Map(_)) => value.and_then(|map| map.get("value")),
        other => other.cloned(),
    };
    match &inner {
        Some(Value::List(items)) => {
            items.iter().map(|item| text(Some(&item))).collect::<Option<Vec<SurrogateText>>>().map(|parts| joined(parts.iter().map(SurrogateText::view), " "))
        }
        other => text(other.as_ref()),
    }
}

/// Give the command and the arguments one part of a task file sets. Takes that part. Returns each,
/// None when the part does not set it.
fn command_of(scope: &Value) -> (Option<SurrogateText>, Option<Vec<SurrogateText>>) {
    let args = match scope.get("args") {
        Some(Value::List(items)) => Some(items.iter().filter_map(|item| command_text(Some(&item))).collect()),
        _ => None,
    };
    (command_text(scope.get("command").as_ref()), args)
}

/// Give the command and the arguments one part of a task file sets on a platform, the platform's
/// block laid over the rest. Takes the part, the platform and whether the block's arguments replace
/// the others. Returns the command and the arguments.
fn for_platform(scope: &Value, platform: Option<&str>, replaces_arguments: bool) -> (Option<SurrogateText>, Option<Vec<SurrogateText>>) {
    let (mut command, mut args) = command_of(scope);
    if let Some(block) = platform.and_then(|platform| scope.get(platform)).filter(|block| block.as_map().is_some()) {
        let (block_command, block_args) = command_of(&block);
        if block_command.is_some() {
            command = block_command;
        }
        if let Some(block_args) = block_args {
            args = Some(match args {
                Some(mut own) if !replaces_arguments => {
                    own.extend(block_args);
                    own
                }
                _ => block_args,
            });
        }
    }
    (command, args)
}

/// Tell whether one part of a task file keeps the task's name off the command line. Takes the part.
/// Returns the answer, or None when the part does not say.
fn suppresses_task_name(scope: &Value) -> Option<bool> {
    match scope.get("suppressTaskName") {
        Some(Value::Bool(value)) => Some(value),
        _ => None,
    }
}

/// List each command line the editor runs for a task, on every platform, the file's command filling
/// in a task that has none. Takes the task and the task file. Returns the lines, each once.
pub fn command_lines(task: &Value, task_file: &Value) -> Vec<SurrogateText> {
    let current = task_file.get("version") != Some(Value::Text("0.1.0".to_string()));
    let mut lines: Vec<SurrogateText> = Vec::new();
    for platform in [None, Some("osx"), Some("linux"), Some("windows")] {
        let (mut command, mut args) = for_platform(task, platform, current);
        if command.is_none() {
            let (file_command, file_args) = for_platform(task_file, platform, current);
            command = file_command;
            let suppressed = suppresses_task_name(task).or_else(|| suppresses_task_name(task_file)).unwrap_or(current);
            let label = task.get("label").filter(|label| current && text(Some(label)).is_some()).or_else(|| task.get("taskName"));
            let named_task: Vec<SurrogateText> = text(label.as_ref()).filter(|label| !suppressed && !label.view().is_empty()).into_iter().collect();
            args = Some(file_args.unwrap_or_default().into_iter().chain(named_task).chain(args.unwrap_or_default()).collect());
        }
        let Some(command) = command else { continue };
        let words: Vec<SurrogateText> = std::iter::once(command).chain(args.unwrap_or_default()).collect();
        let line = joined(words.iter().map(SurrogateText::view), " ");
        if !lines.contains(&line) {
            lines.push(line);
        }
    }
    lines
}

/// List the command texts one part of a task file writes, each platform block's included. Takes that
/// part. Returns the texts, none for a value that is not a mapping.
pub fn command_texts(scope: Option<&Value>) -> Vec<SurrogateText> {
    let Some(scope) = scope.filter(|scope| scope.as_map().is_some()) else { return Vec::new() };
    let mut found: Vec<SurrogateText> = command_text(scope.get("command").as_ref()).filter(|command| !command.view().is_empty()).into_iter().collect();
    for platform in EDITOR_PLATFORMS {
        found.extend(command_texts(scope.get(platform).as_ref()));
    }
    found
}

/// Tell whether the editor runs a task when its folder opens. Takes the task. Returns the answer.
pub fn runs_when_the_folder_opens(task: &Value) -> bool {
    let run_on = task.get("runOptions").filter(|options| options.as_map().is_some()).and_then(|options| options.get("runOn"));
    match run_on.filter(Value::is_truthy) {
        Some(run_on) => named(Some(&run_on)).is_some_and(|name| name.view().is("folderopen")),
        None => task.get("runOn") == Some(Value::Text("folderOpen".to_string())),
    }
}

/// List the tasks a task file holds. Takes the file's value. Returns each task that is a mapping.
pub fn tasks_of(task_file: &Value) -> Vec<Value> {
    match task_file.get("tasks") {
        Some(Value::List(items)) => items.iter().filter(|task| task.as_map().is_some()).collect(),
        Some(task @ Value::Map(_)) => vec![task],
        _ => Vec::new(),
    }
}
