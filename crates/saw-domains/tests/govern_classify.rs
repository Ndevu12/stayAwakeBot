//! Tests for how `saw govern classify` reads a git or gh command line and which commands saw's git
//! stand-in runs as typed, with the settings that keep the folder's own programs from starting.

#![cfg(unix)]

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use saw_domains::govern::classify::{classify, Classified};
use saw_platform::sandbox::Isolated;

fn environment(isolated: &Isolated) -> HashMap<String, String> {
    let mut variables: HashMap<String, String> = isolated.sandbox().env().variables().clone().into_iter().collect();
    variables.insert("XDG_STATE_HOME".into(), isolated.root().join("state").display().to_string());
    variables
}

fn asked(isolated: &Isolated, folder: &Path, tool: &str, args: &[&str]) -> Classified {
    let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    classify(&folder.display().to_string(), tool, &args, &environment(isolated))
}

#[test]
fn a_pull_brings_files_and_is_checked() {
    let isolated = Isolated::new("classify-pull").unwrap();
    let answer = asked(&isolated, isolated.root(), "git", &["pull"]);
    assert!(answer.readable && answer.brings_files && answer.checked);
    assert_eq!(answer.subcommand.as_deref(), Some("pull"));
    assert!(answer.run_with.is_none());
}

#[test]
fn a_status_outside_a_repository_runs_as_typed_with_saws_settings() {
    let isolated = Isolated::new("classify-status").unwrap();
    let folder = isolated.folder("plain").unwrap();
    isolated.folder("plain/inner").unwrap();
    let answer = asked(&isolated, &folder, "git", &["-C", "./inner/", "status"]);
    assert!(answer.readable && !answer.brings_files && !answer.checked, "{answer:?}");
    assert_eq!(answer.folder, Some(folder.join("inner").display().to_string()));
    assert!(answer.run_with.is_some_and(|run_with| !run_with.settings.is_empty()));
}

#[test]
fn an_option_git_reads_differently_is_unreadable_and_checked() {
    let isolated = Isolated::new("classify-unreadable").unwrap();
    let answer = asked(&isolated, isolated.root(), "git", &["--exec-path=/elsewhere", "status"]);
    assert!(!answer.readable && answer.checked);
    assert!(answer.reason.is_some_and(|reason| reason.contains("--exec-path=/elsewhere")));
}

#[test]
fn a_gh_checkout_brings_files_and_a_gh_view_does_not() {
    let isolated = Isolated::new("classify-gh").unwrap();
    let checkout = asked(&isolated, isolated.root(), "gh", &["pr", "checkout", "7"]);
    assert!(checkout.brings_files && checkout.checked);
    let view = asked(&isolated, isolated.root(), "gh", &["pr", "view", "7"]);
    assert!(!view.brings_files && !view.checked && view.run_with.is_none());
    assert_eq!(view.folder, Some(isolated.root().display().to_string()));
}

#[test]
fn settings_that_include_a_file_each_process_finds_in_its_own_place_are_refused() {
    let isolated = Isolated::new("classify-per-process").unwrap();
    for (name, included) in [("direct", "/proc/self/cwd/settings"), ("linked", "here/settings")] {
        let git_dir = isolated.folder(&format!("{name}/.git")).unwrap();
        for folder in ["objects", "refs/heads"] {
            fs::create_dir_all(git_dir.join(folder)).unwrap();
        }
        fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(git_dir.join("config"), format!("[core]\n\trepositoryformatversion = 0\n[include]\n\tpath = {included}\n")).unwrap();
        symlink("/proc/self/cwd", git_dir.join("here")).unwrap();
        let answer = asked(&isolated, &git_dir.parent().unwrap(), "git", &["status"]);
        assert!(answer.checked && answer.run_with.is_none(), "{name}: {answer:?}");
        assert!(answer.reason.is_some_and(|reason| reason.contains("include.path names a file each process finds in a place of its own")), "{name}");
    }
}
