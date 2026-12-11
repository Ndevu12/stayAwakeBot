//! Names the package scripts a command line or an editor task runs through npm, pnpm, yarn or bun.

use saw_utils::characters::{is_space, point_holds};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};

use crate::matchers::editor_task::{command_lines, text};

const NPM_SCRIPT_COMMANDS: [&str; 6] = ["run", "run-script", "start", "test", "restart", "stop"];
const INSTALL_COMMANDS: [&str; 3] = ["install", "i", "ci"];
const INSTALL_SCRIPTS: [&str; 3] = ["install", "prepublish", "prepare"];
const SCRIPT_RUNNERS: [&str; 4] = ["npm", "pnpm", "yarn", "bun"];
const SCRIPT_NAME_END: [char; 10] = ['&', '|', ';', '(', ')', '<', '>', '"', '\'', '`'];
const MOST_HOPS: u32 = 4;
const NPM_TASK_PREFIX: &str = "npm: ";

/// Give the script name a command word writes, cut where shell syntax starts. Takes the word. Returns
/// the name.
fn script_name(word: SurrogateStr<'_>) -> SurrogateStr<'_> {
    word.split_where(|point| SCRIPT_NAME_END.iter().any(|end| u32::from(*end) == point))[0]
}

/// List the package scripts a package manager command runs by name. Takes the command. Returns the
/// install scripts for an install, else the script of that name.
fn scripts_a_command_runs(command: SurrogateStr<'_>) -> Vec<SurrogateText> {
    if command.is_one_of(&INSTALL_COMMANDS) { INSTALL_SCRIPTS.map(SurrogateText::from).to_vec() } else { vec![command.to_text()] }
}

/// List the package scripts a command line runs through npm, pnpm, yarn or bun. Takes the line, which
/// may hold lone surrogates. Returns the names, in order.
pub fn scripts_a_line_runs(line: SurrogateStr<'_>) -> Vec<SurrogateText> {
    let words: Vec<SurrogateStr<'_>> = line
        .split_where(|point| point_holds(point, is_space))
        .into_iter()
        .filter(|word| !word.is_empty())
        .map(|word| word.trim_where(|point| ['"', '\'', '('].iter().any(|ch| u32::from(*ch) == point)))
        .collect();
    let mut names: Vec<SurrogateText> = Vec::new();
    for (at, word) in words.iter().enumerate() {
        let runner = word.after_last('/').lowercase();
        if !runner.view().is_one_of(&SCRIPT_RUNNERS) || at + 1 >= words.len() {
            continue;
        }
        let following: Vec<SurrogateStr<'_>> = words[at + 1..].iter().copied().filter(|word| !word.starts_with("-")).collect();
        let Some(first) = following.first() else { continue };
        let command = script_name(*first);
        if command.is_one_of(&["run", "run-script"]) {
            names.extend(following.get(1).map(|name| script_name(*name).to_text()));
        } else if command.is("restart") {
            names.extend(["restart", "stop", "start"].map(SurrogateText::from));
        } else if command.is_one_of(&INSTALL_COMMANDS) {
            names.extend(scripts_a_command_runs(command));
        } else if command.is_one_of(&NPM_SCRIPT_COMMANDS) || !runner.view().is("npm") {
            names.push(command.to_text());
        }
    }
    names.into_iter().filter(|name| !name.view().is_empty()).collect()
}

/// Give the npm script an editor task or dependency names by its type. Takes the task. Returns the
/// scripts it runs, none when it names none.
fn npm_task_scripts(task: &Value) -> Vec<SurrogateText> {
    match (task.get("type"), task.get("script")) {
        (Some(Value::Text(kind)), Some(script)) if kind == "npm" => text(Some(&script)).map(|script| scripts_a_command_runs(script.view())).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// List the package scripts a task runs, through its own command lines, the npm script it names and
/// the tasks it depends on. Takes the task's position, the file's tasks, the file and how many
/// dependencies deep it sits. Returns the script names.
pub fn task_scripts(at: usize, tasks: &[Value], task_file: &Value, hops: u32) -> Vec<SurrogateText> {
    let task = &tasks[at];
    let mut names = npm_task_scripts(task);
    for line in command_lines(task, task_file) {
        names.extend(scripts_a_line_runs(line.view()));
    }
    let depends = match task.get("dependsOn") {
        Some(Value::List(items)) => items.iter().collect(),
        Some(single @ (Value::Text(_) | Value::TextWithSurrogates(_) | Value::Map(_))) => vec![single],
        _ => Vec::new(),
    };
    for dependency in depends {
        if dependency.as_map().is_some() {
            names.extend(npm_task_scripts(&dependency));
            continue;
        }
        let Some(label) = text(Some(&dependency)) else { continue };
        if let Some(script) = label.view().strip_prefix(NPM_TASK_PREFIX) {
            names.extend(scripts_a_command_runs(script.trim_where(|point| point_holds(point, is_space))));
        }
        if hops < MOST_HOPS {
            for other in 0..tasks.len() {
                if other != at && tasks[other].get("label") == Some(dependency.clone()) {
                    names.extend(task_scripts(other, tasks, task_file, hops + 1));
                }
            }
        }
    }
    names
}
