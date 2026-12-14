//! Reads what git runs for a repository from a request, and stands in for the checks that tell
//! saw's own hooks.

use serde_json::Value as Json;

use saw_detect::matchers::git_exec_surface::{ConfiguredCommand, ExecSurface, Hook, Include, Runs, SawsOwnHooks};

use crate::snapshot::texts;

fn text(value: &Json) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn command(entry: &Json) -> ConfiguredCommand {
    ConfiguredCommand {
        key: text(&entry["key"]),
        value: entry["value"].as_str().map(String::from),
        source: text(&entry["source"]),
        runs: Runs::named(entry["runs"].as_str().unwrap_or_default()).unwrap_or(Runs::Command),
        fires_on_its_own: entry["fires_on_its_own"].as_bool() == Some(true),
        command: entry["command"].as_str().map(String::from),
        git_dir: text(&entry["git_dir"]),
    }
}

/// Read what git runs for a repository. Takes the request's surface. Returns it.
pub fn surface(value: &Json) -> ExecSurface {
    let each = |key: &str| value[key].as_array().cloned().unwrap_or_default();
    ExecSurface {
        work_tree: text(&value["work_tree"]),
        git_dir: value["git_dir"].as_str().map(String::from),
        common_dir: value["common_dir"].as_str().map(String::from),
        git_dirs: texts(&value["git_dirs"]),
        work_trees: each("work_trees").iter().map(|pair| (text(&pair[0]), text(&pair[1]))).collect(),
        commands: each("commands").iter().map(command).collect(),
        hooks: each("hooks").iter().map(|hook| Hook { name: text(&hook["name"]), path: text(&hook["path"]), runs: hook["runs"].as_bool() == Some(true) }).collect(),
        includes: each("includes").iter().map(|include| Include { source: text(&include["source"]), target: text(&include["target"]) }).collect(),
        unexamined: texts(&value["unexamined"]),
    }
}

/// Stand in for the checks that tell saw's own hooks. Returns them.
pub fn stand_in_saws_own_hooks() -> SawsOwnHooks {
    SawsOwnHooks {
        claims_to_be_saws: Box::new(|text| Ok(text.contains("STAND-IN SAW HOOK"))),
        is_exactly_saws: Box::new(|text| Ok(text.contains("STAND-IN UNALTERED"))),
    }
}
