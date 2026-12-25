//! Read git requests as JSON lines and print how saw would run each: the refusal, or the
//! arguments, environment and folder. A variable given in the code points of Python's text, or
//! holding text that is not UTF-8, is written in those code points, a name as `points:` and its list. Used to compare with `main`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::time::Duration;

use saw_git::calls::registered_call;
use saw_git::{self as git, Context, Folders, Request};
use saw_platform::os_text::{os_string_of_text, os_text};
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde_json::Value;

fn os_string_of(given: &Value) -> OsString {
    match given {
        Value::Array(points) => {
            let points = points.iter().filter_map(|point| point.as_u64().and_then(|point| u32::try_from(point).ok())).collect();
            os_string_of_text(&SurrogateText::from_code_points(points)).unwrap_or_default()
        }
        _ => OsString::from(given.as_str().unwrap_or_default()),
    }
}

fn name_of(given: &str) -> OsString {
    match given.strip_prefix("points:[").and_then(|rest| rest.strip_suffix(']')) {
        Some(points) => os_string_of(&Value::from(points.split(", ").filter_map(|point| point.parse::<u64>().ok()).collect::<Vec<_>>())),
        None => OsString::from(given),
    }
}

fn written(value: &OsString) -> Value {
    match value.to_str() {
        Some(text) => Value::from(text),
        None => Value::from(os_text(value).code_points()),
    }
}

fn written_name(name: &OsString) -> String {
    match name.to_str() {
        Some(text) => text.to_string(),
        None => format!("points:{:?}", os_text(name).code_points()),
    }
}

fn context(name: &str) -> Context {
    match name {
        "UNTRUSTED" => Context::Untrusted,
        "SAW_OWNED" => Context::SawOwned,
        "OPERATOR_PUSH" => Context::OperatorPush,
        _ => Context::OperatorConfig,
    }
}

fn main() -> Result<(), String> {
    let stdin = io::stdin();
    let mut out = io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let case: serde_json::Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        let text = |key: &str| case[key].as_str().unwrap_or_default().to_string();
        let map = |key: &str| -> Option<BTreeMap<OsString, OsString>> {
            case[key].as_object().map(|o| o.iter().map(|(k, v)| (name_of(k), os_string_of(v))).collect())
        };
        let folders = Folders { empty_hooks: PathBuf::from(text("hooks")), neutral: PathBuf::from(text("neutral")) };
        let repo = case["repo"].as_str().map(PathBuf::from);
        if case["owned"].as_bool() == Some(true) {
            if let Some(repo) = &repo {
                git::own(repo);
            }
        }
        let callers = map("env");
        let repository_variables = map("named");
        let inherited = map("inherited").unwrap_or_default();
        let args: Vec<String> = case["args"].as_array().into_iter().flatten().filter_map(|a| a.as_str().map(String::from)).collect();
        let prepared = registered_call(context(&text("context")), &args).and_then(|call| {
            let request = Request { call, repo: repo.as_deref(), paths: Vec::new(), settings_file: None, git_dir: None, in_its_working_tree: false, identity: Vec::new(), typed_options: Vec::new(), commit_signing: Vec::new(), env: callers.as_ref(), operator_repository_variables: repository_variables.as_ref(), command_location_options: Vec::new(), saw_settings: None, stdin: None, timeout: Duration::from_secs(1), object_folders: None };
            git::prepare(&request, git::real_git(&inherited).as_deref(), &folders, &inherited)
        });
        let answer = match prepared {
            Ok(invocation) => {
                let argv: Vec<String> = std::iter::once(invocation.program.display().to_string()).chain(invocation.arguments().map(|arg| arg.to_string_lossy().into_owned())).collect();
                let cwd = invocation.cwd.map(|p| p.display().to_string());
                let env: serde_json::Map<String, Value> = invocation.env.iter().map(|(name, value)| (written_name(name), written(value))).collect();
                serde_json::json!({"argv": argv, "env": env, "cwd": cwd})
            }
            Err(git::GitError::NoGit) => serde_json::json!({"no_git": true}),
            Err(error) => serde_json::json!({"refused": error.to_string()}),
        };
        if let Some(repo) = &repo {
            git::disown(repo);
        }
        writeln!(out, "{answer}").map_err(|e| e.to_string())?;
    }
    Ok(())
}
