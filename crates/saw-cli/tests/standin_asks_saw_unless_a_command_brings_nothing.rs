#![cfg(unix)]
//! A command the stand-in reads with certainty as one that brings no files runs straight through,
//! as typed, without asking saw.

mod support;

use std::path::PathBuf;

use saw_platform::sandbox::Isolated;
use support::{linked_asking_a_saw_program_as, run_in, sandbox_variables, script, took, variable, work_folder, Output};

const HELD_INFECTED: &str = r#"{"scan":{"results":[{"verdict":"infected"}]},"next_steps":["Tell whoever pushed it."]}"#;

struct Terminal {
    sandbox: Isolated,
    dir: PathBuf,
    real_log: PathBuf,
    saw_log: PathBuf,
}

impl Terminal {
    fn new(sandbox: Isolated) -> Terminal {
        let dir = work_folder(&sandbox);
        let (real_log, saw_log) = (dir.join("real.log"), dir.join("saw.log"));
        script(&dir.join("real-program"), &format!("#!/bin/sh\necho \"$@\" >> {real_log:?}\n"));
        script(&dir.join("fake-saw"), &format!("#!/bin/sh\necho \"$@\" >> {saw_log:?}\n[ \"$1\" = scan ] && exit 0\nprintf '%s\\n' \"$SAW_FAKE_ANSWER\"\nexit 3\n"));
        Terminal { sandbox, dir, real_log, saw_log }
    }

    fn run_as(&self, tool: &str, args: &[&str]) -> Output {
        let real = if tool == "git" { "SAW_REAL_GIT" } else { "SAW_REAL_GH" };
        let mut variables = sandbox_variables(&self.sandbox);
        variables.extend([
            variable(real, self.dir.join("real-program")),
            variable("SAW_BIN", self.dir.join("fake-saw")),
            variable("SAW_FAKE_ANSWER", HELD_INFECTED),
            variable("PATH", &self.dir),
            variable("SAW_GOVERN_HOLDING", self.dir.join("holding")),
        ]);
        run_in(&linked_asking_a_saw_program_as(&self.sandbox, tool), args, &self.dir, &variables)
    }
}

#[test]
fn a_command_that_brings_no_files_runs_without_asking_saw() {
    let terminal = Terminal::new(Isolated::new("standin-asks-straight").unwrap());
    let spellings: &[&[&str]] = &[
        &["status"],
        &["-c", "core.quotepath=false", "status", "-z"],
        &["--no-pager", "-C", "sub", "log", "-1"],
        &["--version"],
        &["--list-cmds=main"],
        &[],
    ];
    for spelling in spellings {
        terminal.run_as("git", spelling);
        assert_eq!(took(&terminal.saw_log), None, "{spelling:?} asked saw");
        let ran = took(&terminal.real_log).unwrap_or_default();
        let last = ran.lines().last().unwrap_or_default();
        assert_eq!(last, spelling.join(" "), "{spelling:?} did not run as typed in a folder whose settings start no program: {ran}");
    }
}

#[test]
fn listing_pull_requests_runs_without_asking_saw() {
    let terminal = Terminal::new(Isolated::new("standin-asks-gh-list").unwrap());
    terminal.run_as("gh", &["-R", "owner/repo", "pr", "list"]);
    assert_eq!(took(&terminal.saw_log), None, "listing pull requests asked saw");
    assert_eq!(took(&terminal.real_log).as_deref(), Some("-R owner/repo pr list\n"));
}
