#![cfg(unix)]
//! A command run in one folder with `GIT_DIR`, `GIT_WORK_TREE` or `GIT_COMMON_DIR` naming another
//! repository is judged by that repository's own settings, and kept by that repository's digest.

mod support;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_domains::govern::kept_settings;
use saw_git::command_typing::git_reads::Git as Reads;
use saw_git::folder_guard::{fingerprint, Environment, Fingerprint};
use saw_platform::env::Environment as SawEnvironment;
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::Isolated;
use support::{linked_asking_a_saw_program_as, real_git, run_in, sandbox_path, script, variable, work_folder, Output};

const RUNS_AS_TYPED: &str = r#"{"passthrough":true,"reason":"the command brings no files in"}"#;

struct Folders {
    sandbox: Isolated,
    dir: PathBuf,
    here: PathBuf,
    named: PathBuf,
    git: PathBuf,
}

impl Folders {
    fn new(sandbox: Isolated) -> Folders {
        let (git, dir) = (real_git(&sandbox), work_folder(&sandbox));
        std::fs::write(dir.join(".gitconfig"), "[user]\n\tname = Operator\n\temail = operator@example.invalid\n").unwrap();
        let made = Folders { here: dir.join("here"), named: dir.join("named"), sandbox, dir, git };
        for repo in [&made.here, &made.named] {
            std::fs::create_dir_all(repo).unwrap();
            made.real(repo, &["init", "-q", "."]);
            std::fs::write(repo.join("notes.txt"), "one\n").unwrap();
            made.real(repo, &["add", "."]);
            made.real(repo, &["commit", "-q", "-m", "first"]);
        }
        let program = made.dir.join("program");
        script(&program, &format!("#!/bin/sh\necho \"$1\" >> {:?}\ncat\n", made.dir.join("programs.log")));
        let config = made.named.join(".git/config");
        let text = std::fs::read_to_string(&config).unwrap() + &format!("[core]\n\tfsmonitor = {} fsmonitor\n", program.display());
        std::fs::write(&config, text).unwrap();
        script(&made.dir.join("fake-saw"), &format!("#!/bin/sh\nprintf '%s\\n' '{RUNS_AS_TYPED}'\n"));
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

    fn real(&self, repo: &Path, args: &[&str]) {
        assert!(run_in(&self.git, args, repo, &self.variables()).success(), "git {args:?}");
    }

    fn read(&self, folder: &Path, naming: &[(&str, PathBuf)]) -> Fingerprint {
        let mut environ: Environment = self.variables().into_iter().map(|(name, value)| (name.to_string_lossy().into_owned(), value.to_string_lossy().into_owned())).collect();
        environ.extend(naming.iter().map(|(name, value)| (name.to_string(), value.display().to_string())));
        let (left, _taken) = saw_git::command_typing::typed_command::take_environment(&environ);
        fingerprint(&Reads::new(&left).running(&self.git), folder, &["status".to_string()], &environ).unwrap().unwrap()
    }

    fn keep(&self, found: &Fingerprint) {
        let record = kept_settings::record_path(&Stores::new(&SawEnvironment::from_os_variables(self.variables())));
        std::fs::create_dir_all(record.parent().unwrap()).unwrap();
        let kept = serde_json::json!({"version": 1, "repositories": {found.repository.display().to_string(): found.digest()}});
        std::fs::write(record, kept.to_string()).unwrap();
    }

    fn status(&self, naming: &[(&str, PathBuf)]) -> Output {
        let mut variables = self.variables();
        variables.extend([
            variable("SAW_REAL_GIT", &self.git),
            variable("SAW_BIN", self.dir.join("fake-saw")),
            variable("SAW_GOVERN_HOLDING", self.dir.join("holding")),
        ]);
        variables.extend(naming.iter().map(|(name, value)| variable(name, value)));
        let done = run_in(&linked_asking_a_saw_program_as(&self.sandbox, "git"), &["status", "--short"], &self.here, &variables);
        assert!(done.success(), "{}", done.said());
        done
    }

    fn ran(&self) -> String {
        std::fs::read_to_string(self.dir.join("programs.log")).unwrap_or_default()
    }
}

/// List each way of naming the other repository, with the folder whose own reading gives the same
/// fingerprint: the repository, or its git folder for a working tree named from outside it.
fn namings(folders: &Folders) -> Vec<(Vec<(&'static str, PathBuf)>, PathBuf)> {
    let git_dir = folders.named.join(".git");
    vec![
        (vec![("GIT_DIR", git_dir.clone())], folders.named.clone()),
        (vec![("GIT_DIR", git_dir.clone()), ("GIT_WORK_TREE", folders.named.clone())], git_dir.clone()),
        (vec![("GIT_DIR", git_dir.clone()), ("GIT_COMMON_DIR", git_dir.clone())], folders.named.clone()),
    ]
}

#[test]
fn the_named_repository_gives_the_fingerprint_and_its_key() {
    let folders = Folders::new(Isolated::new("standin-named-fingerprint").unwrap());
    let inside = folders.read(&folders.named, &[]);
    assert!(!inside.is_empty() && inside.named() == ["core.fsmonitor"], "{inside:?}");
    assert!(folders.read(&folders.here, &[]).is_empty());
    for (naming, read_alike) in namings(&folders) {
        let read = folders.read(&folders.here, &naming);
        let alike = folders.read(&read_alike, &[]);
        assert_eq!(read.repository, inside.repository, "{naming:?}");
        assert_eq!(read.named(), ["core.fsmonitor"], "{naming:?}");
        assert_eq!(read.digest(), alike.digest(), "{naming:?}");
    }
}

#[test]
fn settings_of_the_named_repository_not_kept_do_not_start_and_are_named() {
    let folders = Folders::new(Isolated::new("standin-named-not-kept").unwrap());
    for (naming, _) in namings(&folders) {
        let done = folders.status(&naming);
        assert_eq!(folders.ran(), "", "{naming:?}: fsmonitor ran without being kept");
        assert!(done.said().contains("settings run core.fsmonitor") && done.said().contains("saw govern trust"), "{naming:?}: {}", done.said());
    }
}

#[test]
fn settings_of_the_named_repository_kept_by_its_digest_start() {
    let folders = Folders::new(Isolated::new("standin-named-kept").unwrap());
    for (naming, read_alike) in namings(&folders) {
        folders.keep(&folders.read(&read_alike, &[]));
        let _ = std::fs::remove_file(folders.dir.join("programs.log"));
        let done = folders.status(&naming);
        assert!(folders.ran().contains("fsmonitor"), "{naming:?}: fsmonitor did not run: {}", done.said());
        assert!(!done.said().contains("saw govern trust"), "{naming:?}: {}", done.said());
    }
}
