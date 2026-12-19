//! Print, for each JSON request on standard input, the holding folder's refusals and clearing for
//! `step` `holding`, the uncommitted paths of `folder` for `step` `uncommitted`, else the location,
//! copy and changes of `command` replayed in `folder`.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use saw_git::command_typing::typed_command::TypedCommand;
use saw_git::governed::listings::IndexEntry;
use saw_git::governed::pull::version::running_version;
use saw_git::governed::{Holding, Location, ReplayedCommand, holding, locate, replay_with, reproduce};
use saw_git::working_tree::uncommitted::uncommitted_paths;
use saw_git::{Folders, Git};
use serde_json::{Value, json};

fn main() -> Result<(), String> {
    let inherited = saw_platform::env::Environment::from_process().os_variables().clone();
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let folders = Folders { empty_hooks: text(&request, "empty_hooks").into(), neutral: text(&request, "neutral").into() };
        for folder in [&folders.empty_hooks, &folders.neutral] {
            std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
        }
        let git = Git::new(folders, inherited.clone());
        let answer = match text(&request, "step").as_str() {
            "holding" => holding_answer(&git, &request),
            "uncommitted" => uncommitted_answer(&git, &request),
            _ => replay_answer(&git, &request),
        };
        writeln!(out, "{answer}").map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn text(request: &Value, key: &str) -> String {
    request[key].as_str().unwrap_or_default().to_string()
}

fn words(value: &Value) -> Vec<String> {
    value.as_array().map(|items| items.iter().filter_map(|item| item.as_str().map(String::from)).collect()).unwrap_or_default()
}

fn holding_answer(git: &Git, request: &Value) -> Value {
    let into = PathBuf::from(text(request, "into"));
    let places: Vec<PathBuf> = words(&request["places"]).into_iter().map(PathBuf::from).collect();
    json!({
        "in_a_repository": holding::in_a_repository(git, &into),
        "holds_other_files": holding::holds_other_files(git, &into),
        "overlaps": holding::overlaps(&into, &places),
        "clear": holding::clear(git, &into),
    })
}

fn uncommitted_answer(git: &Git, request: &Value) -> Value {
    let found = uncommitted_paths(git, Path::new(&text(request, "folder")), Path::new(&text(request, "place")));
    json!({"paths": found.map(|paths| paths.iter().map(|path| lossy(path)).collect::<Vec<_>>())})
}

fn command_of(value: &Value) -> ReplayedCommand {
    let pairs = |key: &str| value[key].as_array().cloned().unwrap_or_default();
    let typed = TypedCommand {
        git_dir: text(value, "git_dir"),
        work_tree: text(value, "work_tree"),
        bare: value["bare"].as_bool().unwrap_or(false),
        settings: pairs("settings").iter().map(|pair| (pair[0].as_str().unwrap_or_default().into(), pair[1].as_str().map(String::from))).collect(),
        locations: pairs("locations").iter().map(|pair| (pair[0].as_str().unwrap_or_default().into(), pair[1].as_str().unwrap_or_default().into())).collect(),
        ..TypedCommand::default()
    };
    ReplayedCommand { typed, sub: text(value, "sub"), rest: words(&value["rest"]), flags: words(&value["flags"]), namespace: text(value, "namespace") }
}

fn replay_answer(git: &Git, request: &Value) -> Value {
    let command = command_of(&request["command"]);
    let location = match locate(git, Path::new(&text(request, "folder")), &command) {
        Ok(location) => location,
        Err(refused) => return json!({"refused": refused}),
    };
    let into = PathBuf::from(text(request, "into"));
    let held = match reproduce(git, &location, &into, &command, request["with_files"].as_bool().unwrap_or(true)) {
        Ok(held) => held,
        Err(refused) => return json!({"location": location_json(&location), "refused": refused}),
    };
    let mut answer = json!({"location": location_json(&location), "holding": holding_json(&held)});
    let unread = |_: &Git| None;
    let version: &dyn Fn(&Git) -> Option<Vec<u64>> = if request["git_version_unread"].as_bool().unwrap_or(false) { &unread } else { &running_version };
    match replay_with(git, &held, &command, &words(&request["signing"]), version) {
        Ok(done) => {
            let files: Vec<Value> = done.files.iter().map(|file| json!([lossy(&file.path), file.mode, file.blob])).collect();
            let index: Vec<Value> = done.index.iter().map(|change| json!([lossy(&change.path), entries(&change.before), entries(&change.after)])).collect();
            let refs: Vec<Value> = done.refs.iter().map(|change| json!([lossy(&change.name), change.new, change.old])).collect();
            answer["replayed"] = json!({
                "finished": done.finished, "said": done.said, "files": files, "files_after": done.files_after, "index": index, "refs": refs,
                "head": done.head, "state_left": done.state_left, "state_removed": done.state_removed, "stash_log": done.stash_log.as_deref().map(lossy),
                "pseudo_refs": done.pseudo_refs, "output": [done.output.0, done.output.1], "fetch_head": done.fetch_head.as_deref().map(lossy),
                "exit_code": done.exit_code, "unchanged": done.unchanged(),
            });
        }
        Err(refused) => answer["refused"] = json!(refused),
    }
    answer
}

fn location_json(location: &Location) -> Value {
    let shown = |path: &Path| path.to_string_lossy().into_owned();
    json!({
        "folder": shown(&location.folder), "git_dir": shown(&location.git_dir), "common_dir": shown(&location.common_dir),
        "work_tree": location.work_tree.as_deref().map(shown), "index_file": shown(&location.index_file), "objects": shown(&location.objects),
        "alternates": location.alternates.iter().map(|path| shown(path)).collect::<Vec<_>>(), "prefix": shown(&location.prefix), "object_format": location.object_format,
        "folder_repository": location.folder_repository.as_deref().map(shown), "writable": location.writable,
    })
}

fn holding_json(held: &Holding) -> Value {
    let index: Vec<Value> = held.index.iter().map(|(path, found)| json!([lossy(path), entries(found)])).collect();
    let state: Vec<Value> = held.state.iter().map(|(name, data)| json!([name, data.as_deref().map(lossy)])).collect();
    json!({"files_before": held.files_before, "refs": held.refs.iter().map(|(name, id)| (lossy(name), id.clone())).collect::<BTreeMap<_, _>>(), "symbolic_refs": held.symbolic_refs.iter().map(|(name, target)| (lossy(name), lossy(target))).collect::<BTreeMap<_, _>>(), "head": held.head, "base": held.base, "index": index, "state": state})
}

fn entries(found: &[IndexEntry]) -> Vec<Value> {
    found.iter().map(|(mode, id, stage)| json!([lossy(mode), lossy(id), lossy(stage)])).collect()
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
