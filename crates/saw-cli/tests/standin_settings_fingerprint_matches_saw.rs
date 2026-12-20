#![cfg(unix)]
//! The stand-in reads the same fingerprint of a repository's own program-running settings as saw's
//! Python: both read every case in `settings_fingerprint_cases.json`.

mod support;

use std::path::Path;

use saw_git::command_typing::git_reads::Git as Reads;
use saw_git::folder_guard::{fingerprint, starts_no_program, Environment};
use saw_platform::sandbox::Isolated;
use support::{real_git, run_in, sandbox_path, variable};

const CASES: &str = include_str!("../../../src/stayawake/bots/mcp/session/tests/settings_fingerprint_cases.json");
const ROOT: &str = "@ROOT@";
const READ_PLAINLY: [&str; 3] = ["no-settings", "settings-that-run-nothing", "only-the-hooks-saw-installs"];

fn build(sandbox: &Isolated, case: &serde_json::Value, operator: &str, git: &Path) -> (std::path::PathBuf, Environment) {
    let root = std::fs::canonicalize(sandbox.folder("case").unwrap()).unwrap();
    let shown = root.display().to_string();
    let global = root.join(".gitconfig");
    std::fs::write(&global, case["operator_settings"].as_str().unwrap_or(operator).replace(ROOT, &shown)).unwrap();
    let quiet = [variable("HOME", &root), variable("GIT_CONFIG_NOSYSTEM", "1"), variable("GIT_CONFIG_GLOBAL", "/dev/null")];
    assert!(run_in(git, &["init", "-q", "repo"], &root, &quiet).success());
    let config = root.join("repo/.git/config");
    let text = std::fs::read_to_string(&config).unwrap() + case["settings"].as_str().unwrap();
    std::fs::write(&config, text).unwrap();
    for (path, contents) in case["files"].as_object().unwrap() {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, contents.as_str().unwrap()).unwrap();
    }
    for (path, target) in case["links"].as_object().into_iter().flatten() {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target.as_str().unwrap(), at).unwrap();
    }
    let mut environ = Environment::new();
    environ.insert("HOME".into(), shown.clone());
    environ.insert("PATH".into(), sandbox_path(sandbox).to_string_lossy().into_owned());
    environ.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    environ.insert("GIT_CONFIG_GLOBAL".into(), global.display().to_string());
    environ.insert("XDG_STATE_HOME".into(), root.join("state").display().to_string());
    environ.insert("XDG_CONFIG_HOME".into(), root.join("config").display().to_string());
    (root, environ)
}

fn reads(environ: &Environment, git: &Path) -> Reads {
    Reads::new(environ).running(git)
}

#[test]
fn a_repository_named_in_the_environment_is_not_read_plainly() {
    let sandbox = Isolated::new("standin-fingerprint-named").unwrap();
    let cases: serde_json::Value = serde_json::from_str(CASES).unwrap();
    let git = real_git(&sandbox);
    let (root, mut environ) = build(&sandbox, &cases["cases"][0], cases["operator_settings"].as_str().unwrap(), &git);
    assert!(starts_no_program(&reads(&environ, &git), &root.join("repo"), &["status".to_string()], &environ));
    environ.insert("GIT_DIR".into(), root.join("repo/.git").display().to_string());
    assert!(!starts_no_program(&reads(&environ, &git), &root.join("repo"), &["status".to_string()], &environ));
}

#[test]
fn every_shared_case_reads_the_same_fingerprint() {
    let cases: serde_json::Value = serde_json::from_str(CASES).unwrap();
    let operator = cases["operator_settings"].as_str().unwrap();
    for case in cases["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let sandbox = Isolated::new(&format!("standin-fingerprint-{name}")).unwrap();
        let git = real_git(&sandbox);
        let (root, mut environ) = build(&sandbox, case, operator, &git);
        let shown = root.display().to_string();
        let read_in = root.join(case["read_in"].as_str().unwrap_or("repo"));
        std::fs::create_dir_all(&read_in).unwrap();
        let named: Environment = case["named"].as_object().into_iter().flatten()
            .map(|(name, value)| (name.clone(), value.as_str().unwrap().replace(ROOT, &shown))).collect();
        let left = environ.clone();
        environ.extend(named);
        let read_at = || fingerprint(&reads(&left, &git), &read_in, &["status".to_string()], &environ)
            .unwrap_or_else(|why| panic!("{name}: {why}"))
            .unwrap_or_else(|| panic!("{name}: no repository"));
        let read = read_at();
        let expected: Vec<Vec<String>> = case["expected"].as_array().unwrap().iter()
            .map(|entry| entry.as_array().unwrap().iter().map(|part| part.as_str().unwrap().replace(ROOT, &shown)).collect())
            .collect();
        let covered: Vec<Vec<String>> = read.entries.iter().filter(|entry| entry[0] != "absent").cloned().collect();
        assert_eq!(covered, expected, "{name}");
        assert_eq!(read.is_empty(), case["starts_nothing"].as_bool().unwrap(), "{name}");
        let read_plainly = starts_no_program(&reads(&left, &git), &read_in, &["status".to_string()], &environ);
        assert!(!read_plainly || read.is_empty(), "{name}: read plainly as starting no program");
        assert_eq!(read_plainly, READ_PLAINLY.contains(&name), "{name}: read plainly");
        if let Some(digest) = case["digest"].as_str() {
            assert_eq!(read.digest(), digest, "{name}");
        }
        for (path, contents) in case["changed"].as_object().into_iter().flatten() {
            std::fs::write(root.join(path), contents.as_str().unwrap()).unwrap();
        }
        if case.get("changed").is_some() {
            assert_ne!(read_at().digest(), read.digest(), "{name}: writing the changed files left the digest as it was");
        }
    }
}
