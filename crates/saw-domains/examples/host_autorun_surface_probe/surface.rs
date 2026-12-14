//! Answers the probe's questions about the whole surface enumeration and the coverage check.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use saw_domains::host::autorun::on_this_host::{check_autorun_on_this_host, SawsRecords};
use saw_domains::host::autorun::provenance::SawsOwn;
use saw_domains::host::autorun::surface::git_hooks::SawHooks;
use saw_git::{Folders, Git};
use saw_platform::env::Environment;
use saw_utils::encodings::surrogate_text::SurrogateText;

use saw_domains::host::autorun::entry::DirectoryListing;
use saw_domains::host::autorun::surface::{enumerate_entries, user_persistence_dirs, SurfacePlaces};
use saw_domains::host::coverage::check_persistence_coverage;
use saw_domains::host::coverage::locations::CertifiedPlaces;
use serde_json::{json, Value};

use crate::entries::found_json;

fn paths(request: &Value, name: &str) -> Vec<PathBuf> {
    request[name].as_array().map(|items| items.iter().filter_map(Value::as_str).map(PathBuf::from).collect()).unwrap_or_default()
}

/// Answer a question this part knows. Takes the question's name and the request. Returns the
/// answer, or none for a question it does not know.
pub fn answer(ask: &str, request: &Value) -> Option<Value> {
    let home = PathBuf::from(request["home"].as_str().unwrap_or(""));
    match ask {
        "enumerate" => {
            let hook_dirs = paths(request, "hook_dirs");
            let given_hook_dirs = move |_: &mut Vec<SurrogateText>| hook_dirs.clone();
            let exec_bit = |_: &Path| true;
            let no_binary = |_: &Path| None::<String>;
            let places = SurfacePlaces {
                persistence_dirs: user_persistence_dirs(&home),
                git_hook_dirs: &given_hook_dirs,
                hooks_honour_exec_bit: &exec_bit,
                binary_plist: &no_binary,
                windows_entries: None,
            };
            let mut listing = DirectoryListing::new();
            let (entries, unread) = enumerate_entries(&places, &mut listing).ok()?;
            let listed: Vec<Value> = listing
                .iter()
                .map(|(folder, names)| json!([folder.display().to_string(), names.iter().map(|name| name.to_string_lossy().into_owned()).collect::<Vec<_>>()]))
                .collect();
            let mut found = found_json(&entries, &unread);
            found["listing"] = Value::Array(listed);
            Some(found)
        }
        "coverage" => {
            let places = CertifiedPlaces {
                persistence_dirs: user_persistence_dirs(&home),
                runner_dirs: paths(request, "runner_dirs"),
                shell_rc_locations: paths(request, "shell_rc_locations"),
                git_hook_dirs: paths(request, "hook_dirs"),
                home,
            };
            let issues = check_persistence_coverage(&places);
            Some(json!(issues.iter().map(|issue| json!([issue.id, issue.severity, issue.title, issue.detail, issue.remediation])).collect::<Vec<_>>()))
        }
        "check_autorun" => Some(check_on_this_host(request)),
        _ => None,
    }
}

struct NothingOurs;

impl SawsOwn for NothingOurs {
    fn is_installed_hook(&self, _script: &str) -> bool {
        false
    }
    fn is_saws_schedule(&self, _path: &Path) -> bool {
        false
    }
}

fn check_on_this_host(request: &Value) -> Value {
    let mut variables: BTreeMap<String, String> = std::env::vars().collect();
    for (name, value) in request["env"].as_object().into_iter().flatten() {
        variables.insert(name.clone(), value.as_str().unwrap_or("").to_string());
    }
    let env = Environment::from_variables(variables.clone());
    let scratch = PathBuf::from(request["scratch"].as_str().unwrap_or(""));
    let folders = Folders { empty_hooks: scratch.join("hooks"), neutral: scratch.join("neutral") };
    let _ = std::fs::create_dir_all(&folders.empty_hooks).and_then(|()| std::fs::create_dir_all(&folders.neutral));
    let git = Git::new(folders, variables);
    let hook_dirs = paths(request, "hook_dirs");
    let given_hook_dirs = move |_: &mut Vec<SurrogateText>| hook_dirs.clone();
    let saw_hooks = SawHooks::new(PathBuf::from(request["managed_hooks"].as_str().unwrap_or("")));
    let records = SawsRecords { git_hook_dirs: &given_hook_dirs, saws_own: &NothingOurs, saw_hooks: &saw_hooks };
    match check_autorun_on_this_host(&env, &git, &records) {
        Ok(issues) => json!(issues.iter().map(|issue| json!([issue.id, issue.severity, issue.title, issue.detail, issue.remediation])).collect::<Vec<_>>()),
        Err(error) => json!({"error": format!("{error:?}")}),
    }
}
