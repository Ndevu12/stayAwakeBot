//! Names the package scripts a command line or an editor task runs through npm, pnpm, yarn or bun.

use saw_utils::characters::is_space;
use saw_utils::data_value::Value;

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
fn script_name(word: &str) -> &str {
    word.split(SCRIPT_NAME_END).next().unwrap_or(word)
}

/// List the package scripts a package manager command runs by name. Takes the command. Returns the
/// install scripts for an install, else the script of that name.
fn scripts_a_command_runs(command: &str) -> Vec<String> {
    if INSTALL_COMMANDS.contains(&command) { INSTALL_SCRIPTS.map(String::from).to_vec() } else { vec![command.to_string()] }
}

/// List the package scripts a command line runs through npm, pnpm, yarn or bun. Takes the line.
/// Returns the names, in order.
pub fn scripts_a_line_runs(line: &str) -> Vec<String> {
    let words: Vec<&str> = line.split(is_space).filter(|word| !word.is_empty()).map(|word| word.trim_matches(['"', '\'', '('])).collect();
    let mut names: Vec<String> = Vec::new();
    for (at, word) in words.iter().enumerate() {
        let runner = word.rsplit('/').next().unwrap_or(word).to_lowercase();
        if !SCRIPT_RUNNERS.contains(&runner.as_str()) || at + 1 >= words.len() {
            continue;
        }
        let following: Vec<&str> = words[at + 1..].iter().copied().filter(|word| !word.starts_with('-')).collect();
        let Some(first) = following.first() else { continue };
        let command = script_name(first);
        if command == "run" || command == "run-script" {
            names.extend(following.get(1).map(|name| script_name(name).to_string()));
        } else if command == "restart" {
            names.extend(["restart", "stop", "start"].map(String::from));
        } else if INSTALL_COMMANDS.contains(&command) {
            names.extend(scripts_a_command_runs(command));
        } else if NPM_SCRIPT_COMMANDS.contains(&command) || runner != "npm" {
            names.push(command.to_string());
        }
    }
    names.into_iter().filter(|name| !name.is_empty()).collect()
}

/// Give the npm script an editor task or dependency names by its type. Takes the task. Returns the
/// scripts it runs, none when it names none.
fn npm_task_scripts(task: &Value) -> Vec<String> {
    match (task.get("type"), task.get("script")) {
        (Some(Value::Text(kind)), Some(script)) if kind == "npm" => text(Some(&script)).map(|script| scripts_a_command_runs(&script)).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// List the package scripts a task runs, through its own command lines, the npm script it names and
/// the tasks it depends on. Takes the task's position, the file's tasks, the file and how many
/// dependencies deep it sits. Returns the script names.
pub fn task_scripts(at: usize, tasks: &[Value], task_file: &Value, hops: u32) -> Vec<String> {
    let task = &tasks[at];
    let mut names = npm_task_scripts(task);
    for line in command_lines(task, task_file) {
        names.extend(scripts_a_line_runs(&line));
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
        if let Some(script) = label.strip_prefix(NPM_TASK_PREFIX) {
            names.extend(scripts_a_command_runs(script.trim_matches(is_space)));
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
