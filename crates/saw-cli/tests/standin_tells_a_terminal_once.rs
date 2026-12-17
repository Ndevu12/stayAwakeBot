#![cfg(unix)]
//! The stand-in tells a terminal it does not ask once per fingerprint and again the next day, any
//! other stream every time, and still asks a person at a terminal.

mod support;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_domains::govern::kept_settings;
use saw_platform::env::Environment as SawEnvironment;
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::Isolated;
use support::{linked_as, real_git, run_in, sandbox_path, script, variable, work_folder, Output};

const RUNS_AS_TYPED: &str = r#"{"passthrough":true,"reason":"the command brings no files in"}"#;

struct Repository {
    sandbox: Isolated,
    dir: PathBuf,
    repo: PathBuf,
    log: PathBuf,
    git: PathBuf,
}

impl Repository {
    fn new(name: &str) -> Repository {
        let sandbox = Isolated::new(name).unwrap();
        let (git, dir) = (real_git(&sandbox), work_folder(&sandbox));
        let (repo, log) = (dir.join("repo"), dir.join("programs.log"));
        std::fs::write(dir.join(".gitconfig"), "[user]\n\tname = Operator\n\temail = operator@example.invalid\n").unwrap();
        std::fs::create_dir_all(repo.join(".husky/_")).unwrap();
        let made = Repository { sandbox, dir, repo, log, git };
        made.real(&["init", "-q", "-b", "main", "."]);
        made.real(&["config", "core.hooksPath", ".husky/_"]);
        script(&made.repo.join(".husky/_/pre-commit"), &format!("#!/bin/sh\necho hook >> {:?}\n", made.log));
        std::fs::write(made.repo.join("notes.txt"), "one\n").unwrap();
        made.real(&["add", "."]);
        script(&made.dir.join("fake-saw"), &format!("#!/bin/sh\necho \"$@\" >> {:?}\nprintf '%s\\n' '{RUNS_AS_TYPED}'\n", made.dir.join("saw.log")));
        made
    }

    fn variables(&self) -> Vec<(OsString, OsString)> {
        vec![
            variable("HOME", &self.dir),
            variable("PATH", sandbox_path(&self.sandbox)),
            variable("GIT_CONFIG_NOSYSTEM", "1"),
            variable("GIT_CONFIG_GLOBAL", self.dir.join(".gitconfig")),
            variable("XDG_CONFIG_HOME", self.dir.join("config")),
            variable("XDG_STATE_HOME", self.dir.join("state")),
            variable("XDG_CACHE_HOME", self.dir.join("cache")),
        ]
    }

    fn real(&self, args: &[&str]) {
        assert!(run_in(&self.git, args, &self.repo, &self.variables()).success(), "git {args:?}");
    }

    fn standin_variables(&self) -> Vec<(OsString, OsString)> {
        let mut variables = self.variables();
        variables.extend([
            variable("SAW_REAL_GIT", &self.git),
            variable("SAW_BIN", self.dir.join("fake-saw")),
            variable("SAW_GOVERN_SYSTEM", "1"),
        ]);
        variables
    }

    /// Run the stand-in with its output captured.
    fn captured(&self, args: &[&str]) -> Output {
        run_in(&linked_as(&self.sandbox, "git"), args, &self.repo, &self.standin_variables())
    }

    /// Run the stand-in at a terminal of its own.
    fn at_a_terminal(&self, args: &str) -> Output {
        let command = format!("{} {args}", linked_as(&self.sandbox, "git").display());
        run_in(Path::new("/usr/bin/script"), &["-qec", &command, "/dev/null"], &self.repo, &self.standin_variables())
    }

    /// Run the stand-in at a terminal with its output piped to `cat` and its errors redirected.
    fn piped_at_a_terminal(&self, args: &str, errors: &str) -> Output {
        self.at_a_terminal(&format!("{args} {errors} | cat"))
    }

    fn told_record(&self) -> PathBuf {
        let environment = SawEnvironment::from_os_variables(self.variables());
        kept_settings::record_path(&Stores::new(&environment)).with_file_name("told-settings.json")
    }

    fn asked_saw(&self) -> String {
        std::fs::read_to_string(self.dir.join("saw.log")).unwrap_or_default()
    }

}

fn told(done: &Output) -> bool {
    done.said().contains("saw govern trust") || String::from_utf8_lossy(&done.stdout).contains("saw govern trust")
}

#[cfg(target_os = "linux")]
#[test]
fn a_caller_that_pipes_its_output_at_a_terminal_is_told_once_then_again_when_the_settings_change() {
    let repository = Repository::new("standin-told-once");
    assert!(told(&repository.piped_at_a_terminal("status --short", "")), "the first call was not told");
    assert!(!told(&repository.piped_at_a_terminal("status --short", "")), "a second call was told again");
    assert!(!told(&repository.piped_at_a_terminal("rev-parse --git-dir", "")), "another command was told again");
    script(&repository.repo.join(".husky/_/pre-push"), "#!/bin/sh\nexit 0\n");
    assert!(told(&repository.piped_at_a_terminal("status --short", "")), "changed settings were not told");
    assert!(!told(&repository.piped_at_a_terminal("status --short", "")), "changed settings were told twice");
}

#[cfg(target_os = "linux")]
#[test]
fn a_notice_thrown_away_or_closed_is_not_counted_as_told() {
    let repository = Repository::new("standin-told-thrown-away");
    for errors in ["2>/dev/null", "2>&-"] {
        repository.piped_at_a_terminal("status --short", errors);
        assert!(!repository.told_record().exists(), "a notice written with {errors} was recorded as told");
    }
    assert!(told(&repository.piped_at_a_terminal("status --short", "")), "a terminal was not told after the notice was thrown away");
}

#[test]
fn a_caller_whose_errors_go_to_a_pipe_is_told_every_time_and_nothing_is_recorded() {
    let repository = Repository::new("standin-told-pipe");
    for _ in 0..2 {
        assert!(told(&repository.captured(&["status", "--short"])), "a caller reading a pipe was not told");
    }
    assert!(!repository.told_record().exists(), "a notice written to a pipe was recorded as told");
}

#[cfg(target_os = "linux")]
#[test]
fn a_person_at_a_terminal_is_still_asked_after_a_captured_caller_was_told() {
    let repository = Repository::new("standin-told-terminal");
    assert!(told(&repository.captured(&["status", "--short"])));
    for _ in 0..2 {
        std::fs::remove_file(repository.dir.join("saw.log")).ok();
        repository.at_a_terminal("status --short");
        assert!(repository.asked_saw().contains("govern trust"), "the person at the terminal was not asked: {:?}", repository.asked_saw());
    }
}

/// Date every tell in the told record this many seconds from now.
fn date_the_tells(repository: &Repository, from_now: i64) {
    let path = repository.told_record();
    let mut record: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    for told in record["told"].as_object_mut().unwrap().values_mut() {
        told["at"] = serde_json::json!(now + from_now);
    }
    std::fs::write(&path, record.to_string()).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn a_tell_from_before_today_or_from_the_future_tells_again() {
    let repository = Repository::new("standin-told-a-day");
    assert!(told(&repository.piped_at_a_terminal("status --short", "")), "the first call was not told");
    assert!(!told(&repository.piped_at_a_terminal("status --short", "")), "a second call was told again");
    date_the_tells(&repository, -(25 * 60 * 60));
    assert!(told(&repository.piped_at_a_terminal("status --short", "")), "a tell more than a day old still silenced the notice");
    assert!(!told(&repository.piped_at_a_terminal("status --short", "")), "the new tell was not recorded");
    date_the_tells(&repository, 60 * 60);
    assert!(told(&repository.piped_at_a_terminal("status --short", "")), "a tell dated in the future silenced the notice");
}
