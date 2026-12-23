//! Tests that git, run as `saw govern classify` answers and through the stand-in, starts no program a
//! repository's settings name, whatever bytes name the file or folder they are in.

#![cfg(target_os = "linux")]

mod support;

use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use serde_json::Value;
use support::kept::Home;
use support::{run_in, variable};

const NAMED: &[u8] = b"caf\xe9";

/// Write the program the settings name, and give its path.
fn monitor(home: &Home) -> String {
    home.program(&home.dir.join("monitor"), "monitor");
    home.dir.join("monitor").display().to_string()
}

fn append(file: &Path, parts: &[&[u8]]) {
    let mut opened = OpenOptions::new().create(true).append(true).open(file).unwrap();
    parts.iter().for_each(|part| opened.write_all(part).unwrap());
}

/// The variables an editor runs git with, none of them naming a settings file.
fn an_editors(home: &Home) -> Vec<(OsString, OsString)> {
    home.variables().into_iter().filter(|(name, _)| !name.as_bytes().starts_with(b"GIT_CONFIG_")).collect()
}

/// Require that plain git starts the repository's program, and that neither the classified command nor the stand-in does.
fn only_plain_git_starts_it(home: &Home, folder: &Path) {
    let mut variables = an_editors(home);
    run_in(&home.git, &["status"], folder, &variables);
    assert!(home.ran().contains("monitor"), "plain git started nothing");
    let answered = run_in(Path::new(env!("CARGO_BIN_EXE_saw")), &["govern", "classify", "--json", "--repo", ".", "--tool", "git", "--", "status"], folder, &variables);
    let answer: Value = serde_json::from_slice(&answered.stdout).unwrap_or_else(|_| panic!("{}", answered.said()));
    let texts = |list: &Value| list.as_array().into_iter().flatten().filter_map(|each| each.as_str().map(String::from)).collect::<Vec<_>>();
    let arguments = [texts(&answer["run_with"]["arguments"]), vec!["status".into()]].concat();
    assert_eq!(answer["checked"], Value::Bool(false), "{answer}");
    variables.extend(answer["run_with"]["environment"].as_object().into_iter().flatten().map(|(name, value)| variable(name, value.as_str().unwrap())));
    let done = run_in(&home.git, &arguments.iter().map(String::as_str).collect::<Vec<_>>(), folder, &variables);
    assert!(done.success(), "{}", done.said());
    assert_eq!(home.ran(), "", "git started it when run as classified: {answer}");
    home.standin(folder, &["status"]);
    assert_eq!(home.ran(), "", "the stand-in's git started it");
}

fn repository(test: &str) -> (Home, PathBuf) {
    let home = Home::new(Isolated::new(test).unwrap());
    let repo = home.repository("repo");
    (home, repo)
}

#[test]
fn a_settings_file_the_repository_includes() {
    for include in ["[include]", "[includeIf \"gitdir:**\"]"] {
        let (home, repo) = repository("classify-include-bytes");
        append(&repo.join(".git").join(OsStr::from_bytes(NAMED)), &[b"[core]\n\tfsmonitor = ", monitor(&home).as_bytes(), b"\n"]);
        append(&repo.join(".git/config"), &[include.as_bytes(), b"\n\tpath = ", NAMED, b"\n"]);
        only_plain_git_starts_it(&home, &repo);
    }
}

#[test]
fn a_settings_file_included_from_the_home_folder() {
    let (home, repo) = repository("classify-include-home-bytes");
    append(&home.dir.join(OsStr::from_bytes(NAMED)), &[b"[core]\n\tfsmonitor = ", monitor(&home).as_bytes(), b"\n"]);
    append(&repo.join(".git/config"), &[b"[include]\n\tpath = ~/", NAMED, b"\n"]);
    only_plain_git_starts_it(&home, &repo);
}

/// Add a submodule in a folder of this name whose own settings name the program.
fn submodule(home: &Home, repo: &Path, folder: &OsStr) {
    let inner = repo.join(folder);
    fs::create_dir_all(&inner).unwrap();
    home.real(&inner, &["init", "-q", "."]);
    home.real(&inner, &["commit", "-q", "--allow-empty", "-m", "inner"]);
    home.real(repo, &["-c", "core.fsmonitor=false", "add", "."]);
    home.real(&inner, &["config", "core.fsmonitor", &monitor(home)]);
    append(&repo.join(".gitmodules"), &[b"[submodule \"", folder.as_bytes(), b"\"]\n\tpath = ", folder.as_bytes(), b"\n\turl = ./one\n"]);
}

#[test]
fn a_submodule_in_a_working_tree_a_setting_names() {
    let (home, repo) = repository("classify-submodule-bytes");
    submodule(&home, &repo, OsStr::from_bytes(&[b"modules-", NAMED].concat()));
    only_plain_git_starts_it(&home, &repo);
}

#[test]
fn settings_kept_for_one_submodule_never_cover_another_whose_name_shows_the_same() {
    let (home, repo) = repository("kept-submodule-bytes");
    let hooks = home.dir.join("hooks");
    fs::create_dir_all(&hooks).unwrap();
    home.real(&repo, &["config", "--global", "core.hooksPath", hooks.to_str().unwrap()]);
    submodule(&home, &repo, OsStr::new("caf\u{fffd}"));
    home.keep(&repo);
    home.standin(&repo, &["status"]);
    assert!(home.ran().contains("monitor"), "the kept program did not start");
    submodule(&home, &repo, OsStr::from_bytes(NAMED));
    home.ran();
    home.standin(&repo, &["status"]);
    assert_eq!(home.ran(), "", "a program nobody kept started");
    let refused = home.fingerprint(&repo).err().expect("settings that cannot be kept exactly");
    assert!(refused.contains("is not valid text"), "{refused}");
}
