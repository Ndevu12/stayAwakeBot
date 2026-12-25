#![cfg(unix)]
//! The stand-in never ends a command with success when saw did not write the update and git did
//! not run, and says what happened.

mod support;

use std::path::PathBuf;

use saw_platform::sandbox::Isolated;
use support::{linked_asking_a_saw_program_as, run_in, sandbox_variables, script, variable, work_folder, Output};

const CLEAN: &str = r#"{"scan":{"any_error":false,"results":[{"verdict":"clean"}]}}"#;
const NOT_WRITTEN: &str = r#"{"applied":false,"reason":"the open folder changed while the update was checked"}"#;
const DECIDE: &str = r#"{"reason":"the repository has no remote to fetch from","decision":{"choices":["run-as-typed","leave-unchanged"]}}"#;

struct Terminal {
    sandbox: Isolated,
    dir: PathBuf,
}

impl Terminal {
    fn new(sandbox: Isolated) -> Terminal {
        let dir = work_folder(&sandbox);
        script(&dir.join("real-git"), &format!("#!/bin/sh\necho \"$@\" >> {:?}\n", dir.join("real.log")));
        script(&dir.join("fake-saw"), &format!(
            "#!/bin/sh\necho \"$@\" >> {:?}\n[ \"$1\" = scan ] && exit 0\n\
             if [ \"$2\" = prepare ]; then printf '%s' \"$SAW_FAKE_PREPARE\"; exit \"$SAW_FAKE_PREPARE_EXIT\"; fi\n\
             [ -n \"$SAW_FAKE_APPLY_ENDS\" ] && kill -9 $$\nprintf '%s\\n' \"$SAW_FAKE_APPLY\"\nexit \"$SAW_FAKE_APPLY_EXIT\"\n",
            dir.join("saw.log")));
        Terminal { sandbox, dir }
    }

    fn fetch(&self, prepare: (&str, i32), apply: (&str, i32), extra: &[(&str, &str)]) -> Output {
        let mut variables = sandbox_variables(&self.sandbox);
        variables.extend([
            variable("SAW_REAL_GIT", self.dir.join("real-git")),
            variable("SAW_BIN", self.dir.join("fake-saw")),
            variable("PATH", &self.dir),
            variable("SAW_GOVERN_HOLDING", self.dir.join("holding")),
            variable("SAW_FAKE_PREPARE", prepare.0),
            variable("SAW_FAKE_PREPARE_EXIT", prepare.1.to_string()),
            variable("SAW_FAKE_APPLY", apply.0),
            variable("SAW_FAKE_APPLY_EXIT", apply.1.to_string()),
        ]);
        variables.extend(extra.iter().map(|(name, value)| variable(name, *value)));
        run_in(&linked_asking_a_saw_program_as(&self.sandbox, "git"), &["fetch", "origin"], &self.dir, &variables)
    }

    fn real_ran(&self) -> bool {
        std::fs::read_to_string(self.dir.join("real.log")).is_ok_and(|ran| !ran.trim().is_empty())
    }

    fn applied(&self) -> bool {
        std::fs::read_to_string(self.dir.join("saw.log")).is_ok_and(|said| said.contains("govern apply"))
    }
}

#[test]
fn an_update_saw_did_not_write_says_so_and_does_not_succeed() {
    let terminal = Terminal::new(Isolated::new("standin-success-not-written").unwrap());
    let out = terminal.fetch((CLEAN, 0), (NOT_WRITTEN, 3), &[]);
    assert_eq!(out.code, Some(3), "{}", out.said());
    assert!(out.said().contains("saw: the open folder changed while the update was checked; git did not run."), "{}", out.said());
    assert!(!terminal.real_ran());
}

#[test]
fn a_write_that_ends_without_an_answer_never_succeeds() {
    let terminal = Terminal::new(Isolated::new("standin-success-ends").unwrap());
    let out = terminal.fetch((CLEAN, 0), ("", 0), &[("SAW_FAKE_APPLY_ENDS", "1")]);
    assert_eq!(out.code, Some(2), "{}", out.said());
    assert!(out.said().contains("may have changed; check it with git status; git did not run."), "{}", out.said());
    assert!(!terminal.real_ran());
}

#[test]
fn an_update_brought_in_with_conflicts_left_is_not_called_unwritten() {
    let terminal = Terminal::new(Isolated::new("standin-success-conflicts").unwrap());
    let out = terminal.fetch((CLEAN, 0), (r#"{"applied":true,"conflicts":["a.txt"]}"#, 3), &[]);
    assert_eq!(out.code, Some(3), "{}", out.said());
    assert!(!out.said().contains("did not run"), "{}", out.said());
}

#[test]
fn a_decision_offered_with_a_clean_exit_leaves_the_folder_when_no_one_decides() {
    let terminal = Terminal::new(Isolated::new("standin-success-undecided").unwrap());
    let out = terminal.fetch((DECIDE, 0), ("", 0), &[]);
    assert_eq!(out.code, Some(2), "{}", out.said());
    assert!(out.said().contains("git did not run"), "{}", out.said());
    assert!(!terminal.real_ran());
    assert!(!terminal.applied(), "saw wrote an update it offered a decision about");
}

#[test]
fn a_check_that_gives_no_answer_says_git_did_not_run() {
    let terminal = Terminal::new(Isolated::new("standin-success-no-answer").unwrap());
    let out = terminal.fetch(("", 1), ("", 0), &[]);
    assert_eq!(out.code, Some(1), "{}", out.said());
    assert!(out.said().contains("saw: this update cannot be checked; the folder is unchanged; git did not run."), "{}", out.said());
    assert!(!terminal.real_ran());
    assert!(!terminal.applied());
}

#[test]
fn a_decision_offered_with_a_clean_exit_runs_as_typed_when_the_user_decides_so() {
    let terminal = Terminal::new(Isolated::new("standin-success-decided").unwrap());
    let out = terminal.fetch((DECIDE, 0), ("", 0), &[("SAW_GOVERN_DECISION", "run-as-typed")]);
    assert_eq!(out.code, Some(0), "{}", out.said());
    assert!(terminal.real_ran(), "the user decided to run it as typed");
    assert!(!terminal.applied(), "saw wrote an update it offered a decision about");
}
