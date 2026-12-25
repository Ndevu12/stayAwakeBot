#![cfg(unix)]
//! When git refuses a command saw ran and changes nothing, the stand-in shows what git said, then
//! asks whether to run the command as typed. Nothing is written.

mod support;

use std::path::PathBuf;

use saw_platform::sandbox::Isolated;
use support::{linked_asking_a_saw_program_as, run_in, sandbox_variables, script, variable, work_folder, Output};

const REFUSED: &str = r#"{"reason":"git stopped when saw ran the command: fatal: Not possible to fast-forward, aborting.","refused":{"exit":128},"output":{"stdout":"","stderr":"hint: Diverging branches can't be fast-forwarded\nfatal: Not possible to fast-forward, aborting.\n"},"decision":{"choices":["run-as-typed","leave-unchanged"]}}"#;

struct Terminal {
    sandbox: Isolated,
    dir: PathBuf,
}

impl Terminal {
    fn new(sandbox: Isolated) -> Terminal {
        let dir = work_folder(&sandbox);
        script(&dir.join("real-git"), &format!("#!/bin/sh\necho \"$@\" >> {:?}\n", dir.join("real.log")));
        script(&dir.join("fake-saw"), &format!(
            "#!/bin/sh\necho \"$@\" >> {:?}\n[ \"$1\" = scan ] && exit 0\nif [ \"$2\" = prepare ]; then printf '%s' \"$SAW_FAKE_PREPARE\"; exit 2; fi\nexit 0\n",
            dir.join("saw.log")));
        Terminal { sandbox, dir }
    }

    fn fetch(&self, extra: &[(&str, &str)]) -> Output {
        let mut variables = sandbox_variables(&self.sandbox);
        variables.extend([
            variable("SAW_REAL_GIT", self.dir.join("real-git")),
            variable("SAW_BIN", self.dir.join("fake-saw")),
            variable("PATH", &self.dir),
            variable("SAW_GOVERN_HOLDING", self.dir.join("holding")),
            variable("SAW_FAKE_PREPARE", REFUSED),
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
fn a_command_git_refuses_shows_what_git_said_and_leaves_the_folder_when_no_one_decides() {
    let terminal = Terminal::new(Isolated::new("standin-refused").unwrap());
    let out = terminal.fetch(&[]);
    let said = out.said();
    assert_eq!(out.code, Some(2), "{said}");
    let git_said = said.find("hint: Diverging branches can't be fast-forwarded\nfatal: Not possible to fast-forward, aborting.\n");
    let left = said.find("git did not run");
    assert!(git_said.is_some() && left.is_some() && git_said < left, "{said}");
    assert!(!terminal.real_ran());
    assert!(!terminal.applied());
}

#[test]
fn a_command_git_refuses_runs_as_typed_when_the_user_decides_so() {
    let terminal = Terminal::new(Isolated::new("standin-refused-decided").unwrap());
    let out = terminal.fetch(&[("SAW_GOVERN_DECISION", "run-as-typed")]);
    assert_eq!(out.code, Some(0), "{}", out.said());
    assert!(out.said().contains("fatal: Not possible to fast-forward, aborting."), "{}", out.said());
    assert!(terminal.real_ran(), "the user decided to run it as typed");
    assert!(!terminal.applied());
}
