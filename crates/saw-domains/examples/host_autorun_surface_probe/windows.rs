//! Answers the probe's questions about the Windows start-up surfaces, with a registry and a WMI
//! answer given in the request.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use saw_domains::host::autorun::entry::AutorunEntry;
use saw_domains::host::autorun::windows::{command_shapes, parse_task, run_key_entries, service_entries, split_command, startup_entries, task_entries, windows_path_text, wmi_entries, RegistryReader};
use saw_platform::env::Environment;
use saw_platform::files::LocalDisk;
use saw_platform::programs::{Asker, Finished};
use saw_platform::registry::{Data, Hive};
use serde_json::{json, Value};

use crate::entries::found_json;

/// A registry whose keys the request names: `values` by `HIVE|key|wow64`, `subkeys` by `HIVE|key`,
/// a null for a key that cannot be read and no mention for an absent one.
struct GivenRegistry<'a>(&'a Value);

fn hive_name(hive: Hive) -> &'static str {
    match hive {
        Hive::CurrentUser => "HKCU",
        Hive::LocalMachine => "HKLM",
    }
}

fn data_of(value: &Value) -> Data {
    match value {
        Value::String(text) => Data::Text(text.clone()),
        Value::Number(number) => Data::Number(number.as_u64().unwrap_or(0)),
        Value::Array(items) => Data::Texts(items.iter().filter_map(|item| item.as_str().map(str::to_string)).collect()),
        _ => Data::Empty,
    }
}

impl RegistryReader for GivenRegistry<'_> {
    fn values(&self, hive: Hive, key: &str, wow64: bool) -> Option<Vec<(String, Data)>> {
        match self.0["values"].get(format!("{}|{key}|{}", hive_name(hive), if wow64 { "True" } else { "False" })) {
            None => Some(Vec::new()),
            Some(Value::Array(pairs)) => Some(pairs.iter().map(|pair| (pair[0].as_str().unwrap_or("").to_string(), data_of(&pair[1]))).collect()),
            Some(_) => None,
        }
    }
    fn subkeys(&self, hive: Hive, key: &str) -> Option<Vec<String>> {
        match self.0["subkeys"].get(format!("{}|{key}", hive_name(hive))) {
            None => Some(Vec::new()),
            Some(Value::Array(names)) => Some(names.iter().filter_map(|name| name.as_str().map(str::to_string)).collect()),
            Some(_) => None,
        }
    }
}

/// Programs whose one answer the request gives: a null exit code for a program that never ran.
struct GivenAnswer<'a>(&'a Value);

impl Asker for GivenAnswer<'_> {
    fn ask(&self, _argv: &[String]) -> Option<Finished> {
        let code = self.0["returncode"].as_i64()?;
        Some(Finished { code: Some(code as i32), stdout: self.0["stdout"].as_str().unwrap_or("").as_bytes().to_vec(), stderr: Vec::new() })
    }
}

fn texts(value: &Value) -> Vec<String> {
    value.as_array().map(|items| items.iter().filter_map(|item| item.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

fn entry_from(value: &Value) -> AutorunEntry {
    let mut entry = AutorunEntry::new(value["location"].as_str().unwrap_or(""), PathBuf::from(value["path"].as_str().unwrap_or("")));
    entry.argv = texts(&value["argv"]);
    entry.body = value["body"].as_str().unwrap_or("").to_string();
    entry.shell_lines = texts(&value["shell_lines"]);
    entry.script = value["script"].as_str().unwrap_or("").to_string();
    entry
}

/// Answer a question about the Windows surfaces. Takes the question's name and the request.
/// Returns the answer, or none for a question it does not know.
pub fn answer(ask: &str, request: &Value) -> Option<Value> {
    let mut unread = Vec::new();
    let found = match ask {
        "split_command" => return Some(json!(split_command(request["command"].as_str().unwrap_or("")))),
        "windows_path_text" => return Some(json!(windows_path_text(request["text"].as_str().unwrap_or("")))),
        "parse_task" => {
            let raw = std::fs::read(request["path"].as_str().unwrap_or("")).unwrap_or_default();
            return Some(parse_task(&raw).map_or(Value::Null, |task| json!([task.actions, task.triggers, task.hidden])));
        }
        "command_shapes" => {
            let variables: BTreeMap<String, String> = serde_json::from_value(request["env"].clone()).unwrap_or_default();
            let env = Environment::from_variables(variables);
            let disk = LocalDisk::new(env.home());
            return Some(match command_shapes(&entry_from(&request["entry"]), &env, &disk) {
                Ok(reasons) => json!(reasons),
                Err(error) => json!({"error": format!("{error:?}")}),
            });
        }
        "startup_entries" => {
            let folders: Vec<PathBuf> = texts(&request["folders"]).into_iter().map(PathBuf::from).collect();
            startup_entries(&folders, &mut unread)
        }
        "task_entries" => task_entries(request["folder"].as_str().map(Path::new), &mut unread),
        "run_key_entries" => run_key_entries(&GivenRegistry(&request["registry"]), &mut unread),
        "service_entries" => service_entries(&GivenRegistry(&request["registry"]), &mut unread),
        "wmi_entries" => wmi_entries(&GivenAnswer(request), &mut unread),
        _ => return None,
    };
    Some(found_json(&found, &unread))
}
