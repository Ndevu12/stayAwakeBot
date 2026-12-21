//! Answers one JSON request a line: take the payload git settings the findings name out of a checkout,
//! and print what was taken out and what was left.

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use saw_act::remediation::git_settings::SettingsTaker;
use saw_detect::matchers::git_exec_surface::{GitExecSurfaceMatcher, SawsOwnHooks};
use saw_detect::obfuscation::analyze_file;
use saw_detect::signatures::Signature;
use saw_engine::examiner::registry::corroborators;
use saw_engine::policy::packaged_signatures;
use saw_git::{Folders, Git};
use saw_model::finding::Finding;
use saw_platform::env::Environment;
use saw_platform::files::LocalDisk;
use serde_json::{Value as Json, json};

/// Read one text field of a request.
fn text(request: &Json, field: &str) -> String {
    request[field].as_str().unwrap_or_default().to_string()
}

/// Answer one request.
fn answer(request: &Json, every: &[Signature], matcher: &GitExecSurfaceMatcher) -> Json {
    let environment = Environment::from_os_variables(std::env::vars_os().collect::<std::collections::BTreeMap<_, _>>());
    let folders = Folders { empty_hooks: PathBuf::from(text(request, "hooks")), neutral: PathBuf::from(text(request, "neutral")) };
    let git = Git::new(folders, environment.os_variables().clone());
    let disk = LocalDisk::new(PathBuf::from(text(request, "home")));
    let findings: Vec<Finding> = request["findings"].as_array().map(|items| items.iter().map(|item| serde_json::from_value(item.clone()).unwrap()).collect()).unwrap_or_default();
    let taker = SettingsTaker { git: &git, pass: None, matcher, every_signature: every, disk: &disk, max_file_bytes: 2_000_000 };
    match taker.take_out_payload_settings(Path::new(&text(request, "root")), &findings) {
        Ok(removal) => json!({
            "stripped": removal.stripped, "absent": removal.absent, "unread": removal.unread,
            "left_reasons": removal.left_reasons, "left_paths": removal.left_paths, "confirmed_hook_left": removal.confirmed_hook_left,
        }),
        Err(error) => json!({"error": format!("{error:?}")}),
    }
}

fn main() {
    let signatures = packaged_signatures().unwrap();
    let every: Vec<Signature> = signatures.every_signature().into_iter().cloned().collect();
    let saws_own_hooks = SawsOwnHooks { claims_to_be_saws: Box::new(|_| Ok(false)), is_exactly_saws: Box::new(|_| Ok(false)) };
    let matcher = GitExecSurfaceMatcher::new(corroborators(), every.clone(), saws_own_hooks, Box::new(analyze_file));
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in io::stdin().lock().lines() {
        let request: Json = serde_json::from_str(&line.unwrap()).unwrap();
        writeln!(out, "{}", answer(&request, &every, &matcher)).unwrap();
    }
}
