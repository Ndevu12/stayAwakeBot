// Unix only: POSIX shell scripts stand in for git and saw.
#![cfg(unix)]
//! When git refuses a command saw ran and changes nothing, the stand-in shows what git said, then
//! asks whether to run the command as typed. Nothing is written.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const STANDIN: &str = env!("CARGO_BIN_EXE_saw-git-standin");
const REFUSED: &str = r#"{"reason":"git stopped when saw ran the command: fatal: Not possible to fast-forward, aborting.","refused":{"exit":128},"output":{"stdout":"","stderr":"hint: Diverging branches can't be fast-forwarded\nfatal: Not possible to fast-forward, aborting.\n"},"decision":{"choices":["run-as-typed","leave-unchanged"]}}"#;

fn exec_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

struct Terminal {
    dir: PathBuf,
    real_log: PathBuf,
    saw_log: PathBuf,
}

impl Terminal {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("saw-standin-refused-{}-{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dir = fs::canonicalize(&dir).unwrap();
        let real_log = dir.join("real.log");
        let saw_log = dir.join("saw.log");
        exec_script(&dir.join("real-git"), &format!("#!/bin/sh\necho \"$@\" >> {real_log:?}\n"));
        exec_script(
            &dir.join("fake-saw"),
            &format!(
                "#!/bin/sh\necho \"$@\" >> {saw_log:?}\n\
                 [ \"$1\" = scan ] && exit 0\n\
                 if [ \"$2\" = prepare ]; then printf '%s' \"$SAW_FAKE_PREPARE\"; exit 2; fi\n\
                 exit 0\n"
            ),
        );
        Terminal { dir, real_log, saw_log }
    }

    fn fetch(&self, prepare: &str, extra: &[(&str, &str)]) -> Output {
        let mut command = Command::new(STANDIN);
        command
            .args(["fetch", "origin"])
            .current_dir(&self.dir)
            .env("SAW_STANDIN_TOOL", "git")
            .env("SAW_REAL_GIT", self.dir.join("real-git"))
            .env("SAW_BIN", self.dir.join("fake-saw"))
            .env("PATH", &self.dir)
            .env("SAW_GOVERN_HOLDING", self.dir.join("holding"))
            .env("SAW_FAKE_PREPARE", prepare)
            .env_remove("SAW_GOVERN_SYSTEM")
            .env_remove("SAW_GOVERN_DECISION")
            .stdin(Stdio::null());
        for (name, value) in extra {
            command.env(name, value);
        }
        command.output().unwrap()
    }

    fn real_ran(&self) -> bool {
        fs::read_to_string(&self.real_log).map(|s| !s.trim().is_empty()).unwrap_or(false)
    }

    fn applied(&self) -> bool {
        fs::read_to_string(&self.saw_log).map(|s| s.contains("govern apply")).unwrap_or(false)
    }
}

#[test]
fn a_command_git_refuses_shows_what_git_said_and_leaves_the_folder_when_no_one_decides() {
    let terminal = Terminal::new("refused");
    let out = terminal.fetch(REFUSED, &[]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{said}");
    let git_said = said.find("hint: Diverging branches can't be fast-forwarded\nfatal: Not possible to fast-forward, aborting.\n");
    let left = said.find("git did not run");
    assert!(git_said.is_some() && left.is_some() && git_said < left, "{said}");
    assert!(!terminal.real_ran());
    assert!(!terminal.applied());
}

#[test]
fn a_command_git_refuses_runs_as_typed_when_the_user_decides_so() {
    let terminal = Terminal::new("decided");
    let out = terminal.fetch(REFUSED, &[("SAW_GOVERN_DECISION", "run-as-typed")]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{said}");
    assert!(said.contains("fatal: Not possible to fast-forward, aborting."), "{said}");
    assert!(terminal.real_ran(), "the user decided to run it as typed");
    assert!(!terminal.applied());
}
