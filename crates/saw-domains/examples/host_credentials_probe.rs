//! Answer questions about the credential check, given as JSON lines: the whole check run against a
//! prepared home with this machine's programs, and its pure parts on given values. Used to compare
//! with `main`.

use std::collections::BTreeMap;
use std::io::{self, BufRead};
use std::path::PathBuf;

use saw_domains::host::credentials::helpers::{github_helpers_in, helper_name, scope_reaches_github, system_default_helper_origin};
use saw_domains::host::credentials::settings::canonical_key;
use saw_domains::host::credentials::stores::{object_paths, windows_removal};
use saw_domains::host::credentials::{check_credentials, keychain_predicate, CredentialHost, HostSystem};
use saw_git::operator_settings::SettingEntry;
use saw_git::{Folders, Git};
use saw_platform::credential_stores::{system_asker, SystemCredentialStores};
use saw_platform::env::Environment;
use serde_json::{json, Value};

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn texts(value: &Value) -> Vec<String> {
    value.as_array().map(|items| items.iter().map(text).collect()).unwrap_or_default()
}

fn system_from(name: &str) -> HostSystem {
    match name {
        "darwin" => HostSystem::MacOs,
        "linux" => HostSystem::Linux,
        "win32" => HostSystem::Windows,
        _ => HostSystem::Other,
    }
}

fn checked(request: &Value) -> Value {
    let variables: BTreeMap<String, String> = request["env"]
        .as_object()
        .map(|given| given.iter().map(|(name, value)| (name.clone(), text(value))).collect())
        .unwrap_or_default();
    let env = Environment::from_variables(variables.clone());
    let folders = Folders { empty_hooks: PathBuf::from(text(&request["hooks"])), neutral: PathBuf::from(text(&request["neutral"])) };
    let git = Git::new(folders, variables);
    let asker = system_asker();
    let stores = SystemCredentialStores::new(&asker);
    let host = CredentialHost {
        env: &env,
        system: system_from(&text(&request["system"])),
        stores: &stores,
        git: &git,
        seeded_repositories: texts(&request["repos"]).into_iter().map(PathBuf::from).collect(),
    };
    json!({"issues": check_credentials(&host), "predicate": keychain_predicate(&host)})
}

fn entries_from(value: &Value) -> Vec<SettingEntry> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| SettingEntry { origin: text(&item[0]), key: text(&item[1]), value: item[2].as_str().map(str::to_string) })
                .collect()
        })
        .unwrap_or_default()
}

fn answer(request: &Value) -> Value {
    match request["question"].as_str().unwrap_or_default() {
        "check" => checked(request),
        "helper_name" => json!(helper_name(&text(&request["value"]))),
        "scope" => json!(scope_reaches_github(&text(&request["value"]))),
        "canonical_key" => json!(canonical_key(&text(&request["value"]))),
        "object_paths" => json!(object_paths(&text(&request["value"]))),
        "windows_removal" => json!(windows_removal(&texts(&request["targets"]))),
        "helpers_in" => json!(github_helpers_in(&entries_from(&request["entries"]))),
        "system_default" => {
            let origins: Vec<(String, String)> =
                request["origins"].as_array().map(|items| items.iter().map(|item| (text(&item[0]), text(&item[1]))).collect()).unwrap_or_default();
            json!(system_default_helper_origin(&origins))
        }
        other => json!({ "unknown_question": other }),
    }
}

fn main() {
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = line.expect("a request line");
        let request: Value = serde_json::from_str(&line).expect("a JSON request");
        println!("{}", serde_json::to_string(&answer(&request)).expect("an answer"));
    }
}
