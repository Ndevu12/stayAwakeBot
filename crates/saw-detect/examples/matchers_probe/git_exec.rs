//! Reads what git runs for a repository from a request, and stands in for the checks that tell
//! saw's own hooks.

use std::path::PathBuf;

use serde_json::Value as Json;

use saw_detect::matchers::git_exec_surface::{ConfiguredCommand, ExecSurface, Hook, Include, Runs, SawsOwnHooks};

use crate::snapshot::texts;

fn text(value: &Json) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn path(value: &Json) -> PathBuf {
    PathBuf::from(value.as_str().unwrap_or_default())
}

fn command(entry: &Json) -> ConfiguredCommand {
    ConfiguredCommand {
        key: text(&entry["key"]),
        value: entry["value"].as_str().map(String::from),
        source: path(&entry["source"]),
        runs: Runs::named(entry["runs"].as_str().unwrap_or_default()).unwrap_or(Runs::Command),
        fires_on_its_own: entry["fires_on_its_own"].as_bool() == Some(true),
        command: entry["command"].as_str().map(String::from),
        git_dir: path(&entry["git_dir"]),
    }
}

/// Read what git runs for a repository. Takes the request's surface. Returns it.
pub fn surface(value: &Json) -> ExecSurface {
    let each = |key: &str| value[key].as_array().cloned().unwrap_or_default();
    ExecSurface {
        work_tree: path(&value["work_tree"]),
        git_dir: value["git_dir"].as_str().map(PathBuf::from),
        common_dir: value["common_dir"].as_str().map(PathBuf::from),
        git_dirs: texts(&value["git_dirs"]).into_iter().map(PathBuf::from).collect(),
        work_trees: each("work_trees").iter().map(|pair| (path(&pair[0]), path(&pair[1]))).collect(),
        commands: each("commands").iter().map(command).collect(),
        hooks: each("hooks").iter().map(|hook| Hook { name: text(&hook["name"]), path: path(&hook["path"]), runs: hook["runs"].as_bool() == Some(true) }).collect(),
        includes: each("includes").iter().map(|include| Include { source: path(&include["source"]), target: path(&include["target"]) }).collect(),
        run_from: Vec::new(),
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
