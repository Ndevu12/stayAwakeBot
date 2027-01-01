//! Tests that saw finds the home folder and keeps its files there from whatever folder it runs in, on every system.

#[path = "support/running.rs"]
mod running;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;

use running::{folder_in, real_git, run_in, sandbox_variables, variable, Output};

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const TEMPLATE: &str = "init.templateDir";

/// An account with a home folder, and a project elsewhere that saw runs in.
struct Account {
    home: PathBuf,
    project: PathBuf,
    git: PathBuf,
    variables: Vec<(OsString, OsString)>,
    _sandbox: Isolated,
}

impl Account {
    fn new(name: &str) -> Account {
        let sandbox = Isolated::new(name).unwrap();
        let (home, project, git) = (folder_in(&sandbox, "home"), folder_in(&sandbox, "project"), real_git(&sandbox));
        let mut variables: Vec<_> = sandbox_variables(&sandbox).into_iter().filter(|(name, _)| !name.to_string_lossy().starts_with("XDG_")).collect();
        variables.extend([variable("USERPROFILE", &home), variable("PATH", git.parent().unwrap())]);
        Account { home, project, git, variables, _sandbox: sandbox }
    }

    fn saw(&self, args: &[&str]) -> Output {
        run_in(Path::new(SAW), args, &self.project, &self.variables)
    }

    fn git(&self, args: &[&str]) -> Output {
        run_in(&self.git, args, &self.project, &self.variables)
    }

    /// Give git's template folder in the account's global settings, empty when unset.
    fn template(&self) -> String {
        String::from_utf8(self.git(&["config", "--global", "--get", TEMPLATE]).stdout).unwrap().trim().to_string()
    }
}

#[test]
fn a_plain_scan_reads_the_home_folder_and_leaves_nothing_in_the_folder_it_runs_in() {
    let account = Account::new("plain-scan");
    let repository = account.home.join("repository");
    assert!(account.git(&["init", "-q", repository.to_str().unwrap()]).success());
    fs::write(repository.join("readme.txt"), "hello\n").unwrap();
    let done = account.saw(&["scan", "--no-advisories", "--no-stream"]);
    let report = String::from_utf8_lossy(&done.stdout).into_owned();
    assert!(done.success() && report.contains("1 targets"), "{}{report}", done.said());
    assert_eq!(fs::read_dir(&account.project).unwrap().count(), 0);
    assert!(account.home.join(".local").join("state").join("saw").is_dir());
}

#[test]
fn saws_hooks_go_into_the_home_folder_and_come_out_again() {
    let account = Account::new("hooks-in-the-home-folder");
    let installed = account.saw(&["hook", "install", "--no-stream"]);
    let template = PathBuf::from(account.template());
    assert!(template.is_absolute() && template.starts_with(&account.home) && template.join("hooks").is_dir(), "{template:?}: {}", installed.said());
    assert_eq!(fs::read_dir(&account.project).unwrap().count(), 0);
    account.saw(&["hook", "uninstall", "--no-stream"]);
    assert_eq!(account.template(), "");
}

#[cfg(windows)]
#[test]
fn a_template_folder_an_earlier_saw_set_without_its_root_is_replaced_and_taken_out() {
    let account = Account::new("template-without-its-root");
    let whole = account.home.join(".config").join("saw").join("git-template");
    let without_root = whole.to_str().unwrap().replacen(r":\", ":", 1);
    for (command, left) in [("install", whole.to_str().unwrap()), ("uninstall", "")] {
        assert!(account.git(&["config", "--global", TEMPLATE, &without_root]).success());
        let done = account.saw(&["hook", command, "--no-stream"]);
        assert_eq!(account.template(), left, "{command}: {}", done.said());
    }
}

#[cfg(windows)]
#[test]
fn a_template_folder_without_its_root_is_not_taken_for_one_git_gives_new_clones() {
    let account = Account::new("template-not-in-use");
    account.saw(&["hook", "install", "--no-stream"]);
    let said = || {
        let status: serde_json::Value = serde_json::from_slice(&account.saw(&["hook", "status", "--json", "--no-stream"]).stdout).unwrap();
        let by_the_template = status["via"].as_array().unwrap().iter().any(|way| way == "template");
        (by_the_template, status["problems"].as_array().unwrap().iter().any(|problem| problem["code"] == "clones-not-seeded"))
    };
    assert_eq!(said(), (true, false));
    let without_root = account.template().replacen(r":\", ":", 1);
    assert!(account.git(&["config", "--global", TEMPLATE, &without_root]).success());
    account.saw(&["hook", "repair", "--no-stream"]);
    assert_eq!(said(), (false, true));
}
