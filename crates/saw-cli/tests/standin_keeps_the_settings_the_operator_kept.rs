#![cfg(unix)]
//! A command the stand-in runs directly keeps the programs a repository's own settings start when the
//! operator kept exactly those settings. Any others do not start, and the stand-in says how to keep them.

mod support;

use std::ffi::OsString;
use std::path::PathBuf;

use saw_domains::govern::kept_settings;
use saw_git::command_typing::git_reads::Git as Reads;
use saw_git::folder_guard::{fingerprint, Environment};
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
    fn new(sandbox: Isolated) -> Repository {
        let (git, dir) = (real_git(&sandbox), work_folder(&sandbox));
        let (repo, log) = (dir.join("repo"), dir.join("programs.log"));
        std::fs::write(dir.join(".gitconfig"), "[user]\n\tname = Operator\n\temail = operator@example.invalid\n").unwrap();
        std::fs::create_dir_all(&repo).unwrap();
        let made = Repository { sandbox, dir, repo, log, git };
        made.real(&["init", "-q", "."]);
        std::fs::write(made.repo.join(".gitattributes"), "*.secret filter=crypt\n").unwrap();
        std::fs::write(made.repo.join("notes.secret"), "one\n").unwrap();
        made.real(&["add", "."]);
        made.real(&["commit", "-q", "-m", "first"]);
        let program = made.dir.join("program");
        script(&program, &format!("#!/bin/sh\necho \"$1\" >> {:?}\ncat\n", made.log));
        let mut config = std::fs::read_to_string(made.repo.join(".git/config")).unwrap();
        config.push_str(&format!("[filter \"crypt\"]\n\tclean = {} cleaned\n\tsmudge = {} smudged\n[core]\n\tfsmonitor = {} fsmonitor\n",
                                 program.display(), program.display(), program.display()));
        std::fs::write(made.repo.join(".git/config"), config).unwrap();
        script(&made.repo.join(".git/hooks/pre-commit"), &format!("#!/bin/sh\necho hook >> {:?}\n", made.log));
        script(&made.dir.join("fake-saw"), &format!("#!/bin/sh\necho \"$@\" >> {:?}\nprintf '%s\\n' '{RUNS_AS_TYPED}'\n", made.dir.join("saw.log")));
        made
    }

    fn variables(&self) -> Vec<(OsString, OsString)> {
        vec![
            variable("HOME", &self.dir),
            variable("PATH", sandbox_path(&self.sandbox)),
            variable("GIT_CONFIG_NOSYSTEM", "1"),
            variable("GIT_CONFIG_GLOBAL", self.dir.join(".gitconfig")),
            variable("XDG_STATE_HOME", self.dir.join("state")),
            variable("XDG_CACHE_HOME", self.dir.join("cache")),
        ]
    }

    fn environ(&self) -> Environment {
        self.variables().into_iter().map(|(name, value)| (name.to_string_lossy().into_owned(), value.to_string_lossy().into_owned())).collect()
    }

    fn record_path(&self) -> PathBuf {
        let environment = SawEnvironment::from_os_variables(self.variables());
        kept_settings::record_path(&Stores::new(&environment))
    }

    fn real(&self, args: &[&str]) {
        assert!(run_in(&self.git, args, &self.repo, &self.variables()).success(), "git {args:?}");
    }

    fn record(&self, table: &str) {
        let environ = self.environ();
        let found = fingerprint(&Reads::new(&environ).running(&self.git), &self.repo, &["status".to_string()], &environ).unwrap().unwrap();
        let record = self.record_path();
        std::fs::create_dir_all(record.parent().unwrap()).unwrap();
        let kept = serde_json::json!({"version": 1, table: {found.repository.display().to_string(): found.digest()}});
        std::fs::write(record, kept.to_string()).unwrap();
    }

    fn standin(&self, args: &[&str]) -> Output {
        self.standin_deciding(args, None)
    }

    fn standin_deciding(&self, args: &[&str], decision: Option<&str>) -> Output {
        let mut variables = self.variables();
        variables.extend(decision.map(|choice| variable("SAW_GOVERN_DECISION", choice)));
        variables.extend([
            variable("SAW_REAL_GIT", &self.git),
            variable("SAW_BIN", self.dir.join("fake-saw")),
            variable("SAW_GOVERN_HOLDING", self.dir.join("holding")),
        ]);
        run_in(&linked_as(&self.sandbox, "git"), args, &self.repo, &variables)
    }

    fn commit(&self) -> Output {
        self.commit_deciding(None)
    }

    fn commit_deciding(&self, decision: Option<&str>) -> Output {
        std::fs::write(self.repo.join("notes.secret"), "two, longer\n").unwrap();
        let done = self.standin_deciding(&["commit", "-q", "-a", "-m", "change"], decision);
        assert!(done.success(), "{}", done.said());
        done
    }

    fn ran(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

#[test]
fn a_kept_repository_runs_its_hook_and_filter_on_commit_and_fsmonitor_on_status() {
    let repository = Repository::new(Isolated::new("standin-kept").unwrap());
    repository.record("repositories");
    let done = repository.commit();
    assert!(repository.ran().contains("hook"), "the pre-commit hook did not run: {:?}", repository.ran());
    assert!(repository.ran().contains("cleaned"), "the filter did not run: {:?}", repository.ran());
    assert!(!done.said().contains("saw govern trust"));
    assert!(repository.standin(&["status", "--short"]).success());
    assert!(repository.ran().contains("fsmonitor"), "fsmonitor did not run: {:?}", repository.ran());
}

#[test]
fn a_repository_not_kept_runs_without_its_programs_and_says_how_to_keep_them() {
    let repository = Repository::new(Isolated::new("standin-not-kept").unwrap());
    let done = repository.commit();
    assert_eq!(repository.ran(), "", "a program the operator did not keep ran");
    assert!(done.said().contains("saw govern trust") && done.said().contains("the pre-commit hook"), "{}", done.said());
    repository.standin(&["status", "--short"]);
    assert_eq!(repository.ran(), "", "fsmonitor ran");
}

#[test]
fn settings_that_changed_since_they_were_kept_are_not_kept() {
    let repository = Repository::new(Isolated::new("standin-kept-changed").unwrap());
    repository.record("repositories");
    script(&repository.repo.join(".git/hooks/pre-commit"), &format!("#!/bin/sh\necho changed-hook >> {:?}\n", repository.log));
    let done = repository.commit();
    assert_eq!(repository.ran(), "", "a changed hook ran");
    assert!(done.said().contains("saw govern trust"));
}

#[test]
fn settings_a_person_answered_no_to_run_without_their_programs_and_still_say_how_to_keep_them() {
    let repository = Repository::new(Isolated::new("standin-kept-declined").unwrap());
    repository.record("declined");
    let done = repository.commit();
    assert_eq!(repository.ran(), "", "a program a person answered no to ran");
    assert!(done.said().contains("saw govern trust"));
}

#[test]
fn a_decision_set_ahead_never_keeps_the_settings() {
    for decision in ["run-as-typed", "yes", "let-in"] {
        let repository = Repository::new(Isolated::new(&format!("standin-kept-decided-{decision}")).unwrap());
        repository.commit_deciding(Some(decision));
        assert_eq!(repository.ran(), "", "{decision} started a program the operator did not keep");
        assert!(!repository.record_path().exists(), "{decision} wrote the record");
    }
}
