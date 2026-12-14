//! Answer questions about the host's start-up and persistence checks, given as JSON lines. Used to
//! compare with `main`.

use std::collections::BTreeMap;
use std::io::{self, BufRead};
use std::path::PathBuf;

use saw_domains::host::agents::{check_agents, installed, KNOWN_AGENTS};
use saw_domains::host::mechanism::git_config::{
    check_git_config_execution, git_config_predicate, global_git_config_paths, global_settings, list_global_settings, GlobalSettingsListing,
};
use saw_domains::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use saw_domains::host::mechanism::shell_profile::{check_shell_profile, shell_startup_locations};
use saw_domains::host::mechanism::signals::{fetch_pipe_exec_source, scratch_exec_source};
use saw_domains::host::mechanism::ssh_keys::check_ssh_authorized_keys;
use saw_domains::host::models::HygieneIssue;
use saw_domains::host::os_service::{check_persistence, ServiceFolders};
use saw_domains::host::outcome::CheckStopped;
use saw_domains::host::risky_commands::invoked_by;
use saw_git::{Folders, Git};
use saw_platform::env::Environment;
use serde_json::{json, Value};

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn paths(value: &Value) -> Vec<PathBuf> {
    value.as_array().map(|items| items.iter().map(|item| PathBuf::from(text(item))).collect()).unwrap_or_default()
}

fn environment(value: &Value) -> Environment {
    let variables: BTreeMap<String, String> =
        value.as_object().map(|map| map.iter().map(|(name, value)| (name.clone(), text(value))).collect()).unwrap_or_default();
    Environment::from_variables(variables)
}

fn answer(result: Result<Vec<HygieneIssue>, CheckStopped>) -> Value {
    match result {
        Ok(issues) => json!({"issues": issues}),
        Err(stopped) => json!({"stopped": [stopped.kind, stopped.message]}),
    }
}

fn listing(value: &Value) -> GlobalSettingsListing {
    match value.as_str() {
        Some("not-run") => GlobalSettingsListing::NotRun,
        Some("refused") => GlobalSettingsListing::Refused,
        _ => GlobalSettingsListing::Listed(text(&value["text"])),
    }
}

fn respond(request: &Value) -> Value {
    let env = environment(&request["env"]);
    let home = env.home();
    match request["ask"].as_str().unwrap_or_default() {
        "patterns" => json!([fetch_pipe_exec_source(), scratch_exec_source()]),
        "invoked" => json!(invoked_by(&text(&request["rule"])).ok()),
        "agents" => answer(check_agents(&installed(KNOWN_AGENTS, &home))),
        "services" => answer(check_persistence(&ServiceFolders {
            systemd_units: paths(&request["systemd"]),
            launch_agents: paths(&request["launchd"]),
        })),
        "ssh" => answer(check_ssh_authorized_keys(&home)),
        "shell" => answer(check_shell_profile(&shell_startup_locations(&env, request["macos"].as_bool().unwrap_or(false)))),
        "git" => {
            let pairs = global_settings(&listing(&request["listing"]));
            let install = recorded_hook_install(&hook_install_record(&env));
            answer(check_git_config_execution(&pairs, &home, install.as_ref()))
        }
        "git_predicate" => json!(git_config_predicate(&global_git_config_paths(&env), || listing(&request["listing"]))),
        "git_listed" => {
            let work = PathBuf::from(text(&request["work"]));
            let folders = Folders { empty_hooks: work.join("hooks"), neutral: work.join("neutral") };
            let git = Git::new(folders, env.variables().clone());
            json!(global_settings(&list_global_settings(&git)))
        }
        other => json!({"unknown": other}),
    }
}

fn main() {
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
        println!("{}", respond(&request));
    }
}
