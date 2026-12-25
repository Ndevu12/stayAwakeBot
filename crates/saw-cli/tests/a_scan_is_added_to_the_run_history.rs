#![cfg(unix)]
//! A `saw scan` adds one line to the run history with its verdict and the names of the options it
//! was given, never a value or a path, and a history it cannot write changes nothing it answers.

mod support;

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use serde_json::Value;
use support::payload_repository::repository;
use support::{Output, run_in, sandbox_path, sandbox_variables, variable};

const SAW: &str = env!("CARGO_BIN_EXE_saw");

struct Home {
    sandbox: Isolated,
    repo: PathBuf,
}

impl Home {
    fn new(name: &str) -> Home {
        let sandbox = Isolated::new(name).unwrap();
        let repo = repository(&sandbox);
        Home { sandbox, repo }
    }

    fn history(&self) -> PathBuf {
        self.sandbox.sandbox().env().xdg_state_home().join("saw").join("history.jsonl")
    }

    fn scan(&self, args: &[&str], more: &[(OsString, OsString)]) -> Output {
        let mut variables = sandbox_variables(&self.sandbox);
        variables.extend([variable("PATH", sandbox_path(&self.sandbox)), variable("GIT_CONFIG_NOSYSTEM", "1")]);
        variables.extend(more.iter().cloned());
        run_in(Path::new(SAW), &[&["scan"], args].concat(), &self.repo, &variables)
    }

    fn lines(&self) -> Vec<Value> {
        fs::read_to_string(self.history()).unwrap_or_default().lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }
}

#[test]
fn a_scan_adds_its_verdict_and_the_names_of_its_options_but_no_value_or_path() {
    let home = Home::new("history-scan");
    let reports = home.sandbox.root().join("reports-folder");
    let repo = home.repo.display().to_string();
    let done = home.scan(&[&repo, "--json", "--no-advisories", "-d", &reports.display().to_string()], &[]);
    assert!(done.success(), "{}", done.said());
    let lines = home.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let run = &lines[0];
    assert_eq!((&run["command"], &run["verdict"], &run["targets"]), (&"scan".into(), &"clean".into(), &1.into()));
    assert_eq!(run["options"], serde_json::json!(["--json", "--no-advisories", "-d"]));
    let written = fs::read_to_string(home.history()).unwrap();
    assert!(!written.contains("reports-folder") && !written.contains(&repo), "{written}");
    home.scan(&[".", "--json"], &[]);
    assert_eq!(home.lines().len(), 2);
}

#[test]
fn a_scan_that_finds_nothing_to_scan_is_added_as_not_finished() {
    let home = Home::new("history-refused");
    home.scan(&["no-such-folder"], &[]);
    assert_eq!(home.lines()[0]["verdict"], "not finished");
}

#[test]
fn no_run_is_added_while_the_history_is_turned_off() {
    let home = Home::new("history-off");
    assert!(home.scan(&[".", "--json"], &[variable("SAW_NO_HISTORY", "1")]).success());
    assert!(!home.history().exists());
}

#[test]
fn a_history_behind_a_link_is_named_and_left_alone_and_the_scan_answers_as_before() {
    let home = Home::new("history-link");
    let elsewhere = home.sandbox.root().join("elsewhere.txt");
    fs::write(&elsewhere, "kept\n").unwrap();
    fs::create_dir_all(home.history().parent().unwrap()).unwrap();
    symlink(&elsewhere, home.history()).unwrap();
    let done = home.scan(&[".", "--json"], &[]);
    assert!(done.success(), "{}", done.said());
    assert!(done.said().contains("was not added to the run history"), "{}", done.said());
    assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "kept\n");
}
