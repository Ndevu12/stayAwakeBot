//! Answer questions about the credential check, given as JSON lines: the whole check run against a
//! prepared home with this machine's programs, and its pure parts on given values. Used to compare
//! with `main`.

use std::collections::BTreeMap;
use std::io::{self, BufRead};
use std::path::PathBuf;

use saw_domains::host::credentials::helpers::{
    github_helpers_in, helper_name, runs_a_helper_that_reads_no_store, scope_reaches_github, system_default_helper_origin,
};
use saw_domains::host::credentials::settings::repository_entries;
use saw_domains::host::credentials::stores::{object_paths, windows_removal};
use saw_domains::host::credentials::{check_credentials, keychain_predicate, plaintext_finding, CredentialHost, HostSystem};
use saw_domains::host::document::as_document;
use saw_domains::host::outcome::{CheckOutcome, CheckState};
use saw_git::environment_settings::canonical_key;
use saw_git::operator_settings::SettingEntry;
use saw_git::{Folders, Git};
use saw_platform::credential_stores::{system_asker, SystemCredentialStores};
use saw_platform::env::Environment;
use saw_platform::files::path_of_text;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::writing::{to_string, Style};
use serde_json::{json, Value};

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn texts(value: &Value) -> Vec<String> {
    value.as_array().map(|items| items.iter().map(text).collect()).unwrap_or_default()
}

/// Read a repository path: a JSON string, or `{"points": [...]}` for a path that is not UTF-8.
fn repository_path(value: &Value) -> PathBuf {
    match value["points"].as_array() {
        Some(points) => {
            let points = points.iter().filter_map(Value::as_u64).map(|point| point as u32).collect();
            path_of_text(&SurrogateText::from_code_points(points)).expect("a path a repository can have")
        }
        None => PathBuf::from(text(value)),
    }
}

fn system_from(name: &str) -> HostSystem {
    match name {
        "darwin" => HostSystem::MacOs,
        "linux" => HostSystem::Linux,
        "win32" => HostSystem::Windows,
        _ => HostSystem::Other,
    }
}

/// Run a question against the host a request prepares, in the environment it gives. Takes the
/// request and the question. Returns its answer.
fn with_host(request: &Value, question: impl FnOnce(&CredentialHost) -> Value) -> Value {
    let variables: BTreeMap<String, String> = request["env"]
        .as_object()
        .map(|given| given.iter().map(|(name, value)| (name.clone(), text(value))).collect())
        .unwrap_or_default();
    with_host_in(Environment::from_variables(variables), request, question)
}

/// Run a question against the host a request prepares, in a given environment. Takes the
/// environment, the request and the question. Returns its answer.
fn with_host_in(env: Environment, request: &Value, question: impl FnOnce(&CredentialHost) -> Value) -> Value {
    let folders = Folders { empty_hooks: PathBuf::from(text(&request["hooks"])), neutral: PathBuf::from(text(&request["neutral"])) };
    let git = Git::new(folders, env.os_variables().clone());
    let asker = system_asker();
    let stores = SystemCredentialStores::new(&asker);
    let host = CredentialHost {
        env: &env,
        system: system_from(&text(&request["system"])),
        stores: &stores,
        git: &git,
        seeded_repositories: request["repos"].as_array().map(|repos| repos.iter().map(repository_path).collect()).unwrap_or_default(),
    };
    question(&host)
}

fn checked(request: &Value) -> Value {
    with_host(request, |host| json!({"issues": check_credentials(host), "predicate": keychain_predicate(host)}))
}

/// Run the whole check in this process's own environment, each entry the system gave it counted.
fn checked_in_this_process(request: &Value) -> Value {
    with_host_in(Environment::from_process(), request, |host| json!({"issues": check_credentials(host), "predicate": keychain_predicate(host)}))
}

/// List a repository's own helper and include settings as `[origin, key, value]` triples.
fn repository_settings(request: &Value) -> Value {
    with_host(request, |host| {
        let entries = repository_entries(host, &repository_path(&request["repo"]));
        json!(entries.map(|found| found.into_iter().map(|entry| json!([entry.origin, entry.key, entry.value])).collect::<Vec<_>>()))
    })
}

fn entries_from(value: &Value) -> Vec<SettingEntry> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| SettingEntry::from_text(&text(&item[0]), &text(&item[1]), item[2].as_str()))
                .collect()
        })
        .unwrap_or_default()
}

fn answer(request: &Value) -> Value {
    match request["question"].as_str().unwrap_or_default() {
        "check" => checked(request),
        "check_in_this_process" => checked_in_this_process(request),
        "repository_entries" => repository_settings(request),
        "helper_name" => json!(helper_name(&text(&request["value"]))),
        "scope" => json!(scope_reaches_github(&text(&request["value"]))),
        "canonical_key" => json!(canonical_key(text(&request["value"]).as_bytes()).map(|key| String::from_utf8_lossy(&key).into_owned())),
        "reads_no_store" => json!(runs_a_helper_that_reads_no_store(&text(&request["value"]))),
        "object_paths" => json!(object_paths(&text(&request["value"]))),
        "windows_removal" => json!(windows_removal(&texts(&request["targets"]))),
        "helpers_in" => json!(github_helpers_in(&entries_from(&request["entries"]))),
        "system_default" => {
            let origins: Vec<(String, String)> =
                request["origins"].as_array().map(|items| items.iter().map(|item| (text(&item[0]), text(&item[1]))).collect()).unwrap_or_default();
            json!(system_default_helper_origin(&origins))
        }
        "plaintext_document" => plaintext_document(&request["home"]),
        other => json!({ "unknown_question": other }),
    }
}

/// Write the audit document holding only the plaintext-file finding for a home folder given as
/// code points, in main's indented layout.
fn plaintext_document(home: &Value) -> Value {
    let points: Vec<u32> = home["points"].as_array().map(|all| all.iter().filter_map(Value::as_u64).map(|point| point as u32).collect()).unwrap_or_default();
    let home = path_of_text(&SurrogateText::from_code_points(points)).expect("a home a path can name");
    let outcome = CheckOutcome {
        label: "credentials".to_string(),
        state: CheckState::Found,
        issues: vec![plaintext_finding(&home.join(".git-credentials"))],
        reason: None,
    };
    json!(to_string(&as_document(&[outcome], ""), Style::INDENTED).expect("the document is JSON"))
}

fn main() {
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = line.expect("a request line");
        let request: Value = serde_json::from_str(&line).expect("a JSON request");
        println!("{}", serde_json::to_string(&answer(&request)).expect("an answer"));
    }
}
