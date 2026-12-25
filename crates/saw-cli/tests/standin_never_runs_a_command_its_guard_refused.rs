#![cfg(unix)]
//! A command in a folder whose settings name a program saw cannot keep from starting never runs on
//! saw's word that it brings no files, nor on a decision set ahead: only a person at a terminal decides.

mod support;

use std::path::PathBuf;

use saw_platform::sandbox::Isolated;
use support::{linked_asking_a_saw_program_as, real_git, run_in, sandbox_path, sandbox_variables, script, variable, work_folder, Output};

const RUNS_AS_TYPED: &str = r#"{"passthrough":true,"reason":"the command brings no files in"}"#;

struct Folder {
    sandbox: Isolated,
    dir: PathBuf,
    repo: PathBuf,
}

impl Folder {
    fn new(sandbox: Isolated) -> Folder {
        let (git, dir) = (real_git(&sandbox), work_folder(&sandbox));
        let repo = dir.join("repo");
        let quiet = [variable("GIT_CONFIG_GLOBAL", "/dev/null"), variable("GIT_CONFIG_NOSYSTEM", "1"), variable("PATH", sandbox_path(&sandbox))];
        assert!(run_in(&git, &["init", "-q", "repo"], &dir, &quiet).success());
        let config = repo.join(".git").join("config");
        let text = std::fs::read_to_string(&config).unwrap() + "[gc]\n\trecentObjectsHook = /nonexistent/planted-program\n";
        std::fs::write(&config, text).unwrap();
        script(&dir.join("real-git"), &format!("#!/bin/sh\necho \"$@\" >> {:?}\nexec {git:?} \"$@\"\n", dir.join("real.log")));
        script(&dir.join("fake-saw"), &format!("#!/bin/sh\necho \"$@\" >> {:?}\nprintf '%s\\n' '{RUNS_AS_TYPED}'\n", dir.join("saw.log")));
        Folder { sandbox, dir, repo }
    }

    fn run(&self, decision: Option<&str>) -> Output {
        let mut variables = sandbox_variables(&self.sandbox);
        variables.extend([
            variable("PATH", sandbox_path(&self.sandbox)),
            variable("SAW_REAL_GIT", self.dir.join("real-git")),
            variable("SAW_BIN", self.dir.join("fake-saw")),
            variable("SAW_GOVERN_HOLDING", self.dir.join("holding")),
            variable("HOME", &self.dir),
            variable("XDG_STATE_HOME", self.dir.join("state")),
            variable("GIT_CONFIG_NOSYSTEM", "1"),
        ]);
        variables.extend(decision.map(|choice| variable("SAW_GOVERN_DECISION", choice)));
        run_in(&linked_asking_a_saw_program_as(&self.sandbox, "git"), &["status"], &self.repo, &variables)
    }

    fn asked_saw(&self) -> bool {
        std::fs::read_to_string(self.dir.join("saw.log")).unwrap_or_default().contains("govern prepare")
    }

    fn ran_the_command(&self) -> bool {
        std::fs::read_to_string(self.dir.join("real.log")).unwrap_or_default().lines().any(|line| line.ends_with("status"))
    }
}

#[test]
fn with_no_one_to_ask_git_does_not_run_and_the_folder_is_unchanged() {
    let folder = Folder::new(Isolated::new("standin-guard-refused").unwrap());
    let done = folder.run(None);
    assert!(folder.asked_saw(), "saw was not asked: {}", done.said());
    assert!(!folder.ran_the_command(), "git ran on saw's word alone");
    assert!(!done.success());
    assert!(done.said().contains("left the folder unchanged"), "{}", done.said());
}

#[test]
fn a_decision_set_ahead_never_runs_a_command_the_guard_refused() {
    let folder = Folder::new(Isolated::new("standin-guard-refused-decided").unwrap());
    let done = folder.run(Some("run-as-typed"));
    assert!(!folder.ran_the_command(), "git ran on a decision set ahead in the environment");
    assert!(!done.success());
    assert!(done.said().contains("left the folder unchanged"), "{}", done.said());
}
