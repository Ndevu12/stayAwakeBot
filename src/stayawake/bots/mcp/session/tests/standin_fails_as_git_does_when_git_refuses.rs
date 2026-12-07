// Unix only: POSIX shell scripts stand in for git and saw.
#![cfg(unix)]
//! When git refuses a command and changes nothing, the stand-in says what git said and fails with
//! git's code. Nothing is written and the real git does not run.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const STANDIN: &str = env!("CARGO_BIN_EXE_saw-git-standin");
const REFUSED: &str = r#"{"reason":"git stopped when saw ran the command: fatal: Not possible to fast-forward, aborting.","checked":true,"refused":{"exit":128},"output":{"stdout":"","stderr":"hint: Diverging branches can't be fast-forwarded\nfatal: Not possible to fast-forward, aborting.\n"},"decision":{"choices":["leave-unchanged"]}}"#;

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
fn a_command_git_refuses_says_what_git_said_and_fails_with_its_code() {
    let terminal = Terminal::new("refused");
    let out = terminal.fetch(REFUSED, &[]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(128), "{said}");
    assert!(said.ends_with("hint: Diverging branches can't be fast-forwarded\nfatal: Not possible to fast-forward, aborting.\n"),
            "{said}");
    assert!(!said.contains("did not run") && !said.contains("saw: checked"), "{said}");
    assert!(out.stdout.is_empty());
    assert!(!terminal.real_ran());
    assert!(!terminal.applied());
}

#[test]
fn a_command_git_refuses_never_runs_as_typed_even_when_decided() {
    let terminal = Terminal::new("decided");
    let out = terminal.fetch(REFUSED, &[("SAW_GOVERN_DECISION", "run-as-typed")]);
    assert_eq!(out.status.code(), Some(128), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!terminal.real_ran());
    assert!(!terminal.applied());
}

#[test]
fn a_refusal_that_names_a_success_still_fails() {
    let terminal = Terminal::new("zero");
    let out = terminal.fetch(&REFUSED.replace(r#""exit":128"#, r#""exit":0"#), &[]);
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!terminal.real_ran());
}
