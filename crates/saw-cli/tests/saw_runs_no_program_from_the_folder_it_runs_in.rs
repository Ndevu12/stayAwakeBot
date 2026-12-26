#![cfg(unix)]
//! saw runs no program found on PATH in the folder it or a command runs in, or a folder in it, still
//! finds programs when it runs in a system folder, and names a PATH entry that is no absolute folder.

mod support;

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;
use serde_json::{json, Map, Value};
use support::payload_repository::{repository, repository_named};
use support::{Output, real_git, run_as_typed, run_in, sandbox_path, sandbox_variables, variable};

const SAW: &str = env!("CARGO_BIN_EXE_saw");

/// Run saw in a folder with this entry first on PATH, reading this input.
fn saw_with_path_first(isolated: &Isolated, folder: &Path, first: &str, args: &[&str], input: Option<Vec<u8>>) -> Output {
    saw_with_path(isolated, folder, path_with_first(isolated, first), args, input)
}

/// Run saw in a folder with this PATH, reading this input.
fn saw_with_path(isolated: &Isolated, folder: &Path, path: OsString, args: &[&str], input: Option<Vec<u8>>) -> Output {
    let mut environment: BTreeMap<_, _> = sandbox_variables(isolated).into_iter().collect();
    environment.extend([variable("PATH", path), variable("GIT_CONFIG_NOSYSTEM", "1")]);
    let asker = FolderAsker { folder: folder.to_path_buf(), environment, input, timeout: Duration::from_secs(300) };
    let argv: Vec<String> = std::iter::once(SAW.to_string()).chain(args.iter().map(|arg| arg.to_string())).collect();
    let done = asker.ask(&argv).expect("saw ran and finished in time");
    Output { code: done.code, stdout: done.stdout, stderr: done.stderr }
}

fn path_with_first(isolated: &Isolated, first: &str) -> OsString {
    let mut path = OsString::from(format!("{first}:"));
    path.push(sandbox_path(isolated));
    path
}

/// Make a repository in the sandbox's home folder, giving its folder.
fn project(isolated: &Isolated) -> PathBuf {
    repository_named(isolated, OsStr::new("home/project"))
}

/// Place a `git` in a folder of a repository that notes each run, giving the note's file.
fn plant_git(isolated: &Isolated, repo: &Path) -> PathBuf {
    plant(isolated, repo, "git", &format!("exec '{}' \"$@\"", real_git(isolated).display()))
}

/// Place a program in a folder of a repository that notes each run, then does this, giving the note's file.
fn plant(isolated: &Isolated, repo: &Path, name: &str, then: &str) -> PathBuf {
    let marker = isolated.root().join(format!("the planted {name} ran"));
    let planted = format!("#!/bin/sh\necho \"$@\" >> '{}'\n{then}\n", marker.display());
    let relative = repo.strip_prefix(isolated.root()).unwrap().join("tools/bin").join(name);
    isolated.program(&relative.to_string_lossy(), planted.as_bytes(), 0o755).unwrap();
    marker
}

fn said(done: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&done.stdout), String::from_utf8_lossy(&done.stderr))
}

#[test]
fn a_git_placed_in_the_project_saw_scans_never_runs() {
    let isolated = Isolated::new("no-program-from-the-project").unwrap();
    let repo = project(&isolated);
    let marker = plant_git(&isolated, &repo);
    let first = repo.join("tools/bin").display().to_string();
    let done = saw_with_path_first(&isolated, &repo, &first, &["scan", ".", "--no-advisories"], None);
    assert!(!marker.exists(), "the planted git ran: {:?}\n{}", fs::read_to_string(&marker), said(&done));
    assert!(said(&done).contains("~/project"), "{}", said(&done));
}

#[test]
fn a_git_placed_in_the_project_named_in_other_letters_never_runs() {
    let isolated = Isolated::new("no-program-from-the-project-respelled").unwrap();
    let repo = project(&isolated);
    let marker = plant_git(&isolated, &repo);
    let respelled = repo.with_file_name(repo.file_name().unwrap().to_string_lossy().to_uppercase()).join("tools/bin");
    if !respelled.join("git").exists() {
        return;
    }
    let done = saw_with_path_first(&isolated, &repo, &respelled.display().to_string(), &["scan", ".", "--no-advisories"], None);
    assert!(!marker.exists(), "the planted git ran: {:?}\n{}", fs::read_to_string(&marker), said(&done));
}

#[test]
fn classify_serve_runs_no_git_from_the_folder_a_request_names() {
    let isolated = Isolated::new("no-program-from-a-requested-folder").unwrap();
    let repo = project(&isolated);
    let marker = plant_git(&isolated, &repo);
    let mut environment: Map<String, Value> =
        sandbox_variables(&isolated).into_iter().map(|(name, value)| (name.to_string_lossy().into_owned(), json!(value.to_string_lossy()))).collect();
    let first = repo.join("tools/bin").display().to_string();
    environment.insert("PATH".into(), json!(path_with_first(&isolated, &first).to_string_lossy()));
    let requests: String = ["status", "pull"]
        .iter()
        .map(|subcommand| format!("{}\n", json!({"tool": "git", "repo": repo, "argv": [subcommand], "environment": environment})))
        .collect();
    let done = saw_with_path_first(&isolated, isolated.root(), "/usr/bin", &["govern", "classify", "--serve"], Some(requests.into_bytes()));
    assert!(!marker.exists(), "the planted git ran: {:?}\n{}", fs::read_to_string(&marker), said(&done));
    let answers: Vec<Value> = String::from_utf8_lossy(&done.stdout).lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    let subcommands: Vec<&str> = answers.iter().filter_map(|answer| answer["subcommand"].as_str()).collect();
    assert_eq!(subcommands, ["status", "pull"], "{}", said(&done));
}

/// Run prepare for a fetch in `here` that names `there`, a planted `git` and `ssh` first on PATH in
/// `there`. Give the planted programs' notes, none when neither ran, and what saw said.
fn prepare_fetch_naming_there(name: &str, options: impl Fn(&Path) -> Vec<String>) -> (Option<String>, String) {
    let isolated = Isolated::new(name).unwrap();
    let here = repository_named(&isolated, OsStr::new("here"));
    let there = project(&isolated);
    let markers = [plant(&isolated, &there, "ssh", "exit 1"), plant_git(&isolated, &there)];
    for repo in [&here, &there] {
        let repo_text = repo.display().to_string();
        let added = run_in(&real_git(&isolated), &["-C", &repo_text, "remote", "add", "origin", "ssh://127.0.0.1:1/nothing.git"], isolated.root(), &sandbox_variables(&isolated));
        assert!(added.success(), "{}", added.said());
    }
    let first = there.join("tools/bin").display().to_string();
    let (holding, here_text) = (isolated.root().join("holding").display().to_string(), here.display().to_string());
    let mut args: Vec<String> = ["govern", "prepare", "--repo", &here_text, "--into", &holding, "--tool", "git", "--"].map(String::from).to_vec();
    args.extend(options(&there));
    args.extend(["fetch", "origin"].map(String::from));
    let done = saw_with_path_first(&isolated, &here, &first, &args.iter().map(String::as_str).collect::<Vec<_>>(), None);
    let notes: Vec<String> = markers.iter().filter_map(|marker| fs::read_to_string(marker).ok()).collect();
    ((!notes.is_empty()).then(|| notes.join("\n")), said(&done))
}

#[test]
fn prepare_runs_no_program_from_the_folder_a_command_names_with_c() {
    let (ran, said) = prepare_fetch_naming_there("no-program-from-a-c-folder", |there| vec!["-C".into(), there.display().to_string()]);
    assert!(ran.is_none(), "a planted program ran: {ran:?}\n{said}");
}

#[test]
fn prepare_runs_no_program_from_the_work_tree_of_a_line_it_cannot_read() {
    let probe = Isolated::new("exec-path-of-git").unwrap();
    let exec_path = String::from_utf8(run_in(&real_git(&probe), &["--exec-path"], probe.root(), &sandbox_variables(&probe)).stdout).unwrap();
    let (ran, said) = prepare_fetch_naming_there("no-program-from-an-unread-line", |there| {
        let named = [format!("--git-dir={}", there.join(".git").display()), format!("--work-tree={}", there.display())];
        std::iter::once(format!("--exec-path={}", exec_path.trim())).chain(named).collect()
    });
    assert!(ran.is_none(), "a planted program ran: {ran:?}\n{said}");
}

#[test]
fn prepare_runs_no_program_from_the_work_tree_a_command_names() {
    let (ran, said) = prepare_fetch_naming_there("no-program-from-a-named-work-tree", |there| {
        vec![format!("--git-dir={}", there.join(".git").display()), format!("--work-tree={}", there.display())]
    });
    assert!(ran.is_none(), "a planted program ran: {ran:?}\n{said}");
}

#[test]
fn a_gh_placed_in_the_project_saw_runs_in_never_runs() {
    let isolated = Isolated::new("no-program-gh-from-the-project").unwrap();
    let repo = project(&isolated);
    let marker = plant(&isolated, &repo, "gh", "exit 1");
    let first = repo.join("tools/bin").display().to_string();
    let done = saw_with_path_first(&isolated, &repo, &first, &["auth", "status"], None);
    assert!(!marker.exists(), "the planted gh ran: {:?}\n{}", fs::read_to_string(&marker), said(&done));
}

#[test]
fn run_from_a_system_folder_saw_still_finds_git_there() {
    let isolated = Isolated::new("no-program-system-folder").unwrap();
    let repo = repository(&isolated);
    if !Path::new("/usr/bin/git").exists() {
        return;
    }
    let nothing_here = isolated.folder("nothing-here").unwrap();
    let path = std::env::join_paths([Path::new("/usr/bin"), &nothing_here]).unwrap();
    let done = saw_with_path(&isolated, Path::new("/usr"), path, &["scan", &repo.display().to_string(), "--no-advisories"], None);
    assert!(!said(&done).contains("git is not installed"), "{}", said(&done));
    assert!(said(&done).contains(&repo.display().to_string()), "{}", said(&done));
}

#[test]
fn a_path_entry_that_names_no_absolute_folder_is_named_once() {
    let isolated = Isolated::new("no-program-relative-entry").unwrap();
    let environment = sandbox_variables(&isolated).into_iter().chain([variable("PATH", path_with_first(&isolated, "relative-bin"))]);
    let done = run_as_typed(Path::new(SAW), &["--version"], isolated.root(), &environment.collect::<Vec<_>>());
    let stderr = String::from_utf8_lossy(&done.stderr);
    let notice = "saw: PATH names the folder saw runs in ('relative-bin'). saw removed it for every program it starts.";
    assert_eq!(stderr.matches(notice).count(), 1, "{stderr}");
    assert!(String::from_utf8_lossy(&done.stdout).starts_with("saw (stayawakebot) "));
}
