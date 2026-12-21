#![cfg(unix)]
//! Kept settings start a relative hooks folder's hooks only where git runs the folder they cover: inside
//! the working tree, or in a repository's own folder without one. Elsewhere git runs without them.

mod support;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_domains::govern::keeping_settings::{fingerprint_of, keep};
use saw_platform::env::Environment;
use saw_platform::sandbox::Isolated;
use support::{linked_as, linked_asking_a_saw_program_as, real_git, run_in, sandbox_path, script, variable, work_folder, Output};

const RUNS_AS_TYPED: &str = r#"{"passthrough":true,"reason":"the command brings no files in"}"#;

struct Kept {
    sandbox: Isolated,
    dir: PathBuf,
    log: PathBuf,
    git: PathBuf,
}

impl Kept {
    fn new(name: &str) -> Kept {
        let sandbox = Isolated::new(name).unwrap();
        let (git, dir) = (real_git(&sandbox), work_folder(&sandbox));
        std::fs::write(dir.join(".gitconfig"), "[user]\n\tname = Operator\n\temail = operator@example.invalid\n").unwrap();
        script(&dir.join("fake-saw"), &format!("#!/bin/sh\nprintf '%s\\n' '{RUNS_AS_TYPED}'\n"));
        let kept = Kept { log: dir.join("programs.log"), sandbox, dir, git };
        kept.real(&["init", "-q", "--bare", "target.git"], &kept.dir.clone());
        kept
    }

    /// Make a working tree with one commit whose relative hooks folder `.githooks` holds kept hooks.
    fn working_tree(&self) -> PathBuf {
        let repo = self.dir.join("repo");
        std::fs::create_dir_all(repo.join("sub")).unwrap();
        self.real(&["init", "-q", "."], &repo);
        std::fs::write(repo.join("notes.txt"), "one\n").unwrap();
        self.real(&["add", "notes.txt"], &repo);
        self.real(&["commit", "-q", "-m", "first"], &repo);
        self.real(&["config", "core.hooksPath", ".githooks"], &repo);
        for name in ["pre-commit", "pre-push"] {
            self.hook(&repo.join(".githooks"), "kept", name);
        }
        repo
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

    fn real(&self, args: &[&str], folder: &Path) {
        assert!(run_in(&self.git, args, folder, &self.variables()).success(), "git {args:?}");
    }

    fn hook(&self, folder: &Path, said: &str, name: &str) {
        std::fs::create_dir_all(folder).unwrap();
        script(&folder.join(name), &format!("#!/bin/sh\necho \"{said} {name}\" >> {:?}\n", self.log));
    }

    /// Keep the settings `saw govern trust` reads in a folder.
    fn keep(&self, folder: &Path) {
        let environment = Environment::from_os_variables(self.variables());
        assert!(keep(&environment, &fingerprint_of(&environment, folder).unwrap().unwrap()));
    }

    /// Run git through a stand-in program with this sandbox's variables and a command's location.
    fn standin(&self, program: &Path, args: &[&str], folder: &Path, location: &[(&str, &Path)]) -> Output {
        let mut variables = self.variables();
        variables.extend(location.iter().map(|(name, value)| variable(name, *value)));
        variables.extend([variable("SAW_REAL_GIT", &self.git), variable("SAW_BIN", self.dir.join("fake-saw")),
                          variable("SAW_GOVERN_HOLDING", self.dir.join("holding"))]);
        run_in(program, args, folder, &variables)
    }

    /// Give the stand-in that runs saw's engine itself.
    fn engine(&self) -> PathBuf {
        linked_as(&self.sandbox, "git")
    }

    /// Give the stand-in whose scripted saw answers that the command runs as typed.
    fn run_as_typed(&self) -> PathBuf {
        linked_asking_a_saw_program_as(&self.sandbox, "git")
    }

    fn push(&self, through: &Path, folder: &Path, location: &[(&str, &Path)], branch: &str) -> Output {
        let target = self.dir.join("target.git").display().to_string();
        self.standin(through, &["push", "-q", &target, &format!("HEAD:refs/heads/{branch}")], folder, location)
    }

    fn commit(&self, through: &Path, repo: &Path, folder: &Path, location: &[(&str, &Path)]) -> Output {
        std::fs::write(repo.join("notes.txt"), format!("{:?}\n", std::time::SystemTime::now())).unwrap();
        self.standin(through, &["commit", "-q", "-a", "-m", "change"], folder, location)
    }

    /// Take what the hooks wrote since the last call.
    fn ran(&self) -> String {
        let text = std::fs::read_to_string(&self.log).unwrap_or_default();
        let _ = std::fs::remove_file(&self.log);
        text
    }
}

#[test]
fn a_push_from_outside_the_work_tree_runs_no_hook_from_the_folder_it_runs_in() {
    let kept = Kept::new("standin-kept-push-outside");
    let repo = kept.working_tree();
    kept.keep(&repo);
    let outside = kept.dir.join("outside");
    kept.hook(&outside.join(".githooks"), "outside", "pre-push");
    let git_dir = repo.join(".git");
    let location = [("GIT_DIR", git_dir.as_path()), ("GIT_WORK_TREE", repo.as_path())];
    let checked = kept.push(&kept.engine(), &outside, &location, "outside");
    assert_eq!(kept.ran(), "", "a hook ran from outside the kept hooks folder: {}", checked.said());
    assert!(!checked.success() && checked.said().contains("cannot be checked"), "{}", checked.said());
    let done = kept.push(&kept.run_as_typed(), &outside, &location, "outside");
    assert_eq!(kept.ran(), "", "a hook ran from outside the kept hooks folder: {}", done.said());
    assert!(done.said().contains("saw govern trust"), "{}", done.said());
}

#[test]
fn a_commit_from_outside_the_work_tree_runs_without_the_kept_settings() {
    let kept = Kept::new("standin-kept-commit-outside");
    let repo = kept.working_tree();
    kept.keep(&repo);
    let outside = kept.dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let git_dir = repo.join(".git");
    let done = kept.commit(&kept.run_as_typed(), &repo, &outside, &[("GIT_DIR", &git_dir), ("GIT_WORK_TREE", &repo)]);
    assert!(done.success(), "{}", done.said());
    assert_eq!(kept.ran(), "", "a hook ran for a command from outside the working tree");
    assert!(done.said().contains("saw govern trust"), "{}", done.said());
}

#[test]
fn a_commit_and_a_push_from_the_top_and_from_a_subfolder_run_the_kept_hooks() {
    let kept = Kept::new("standin-kept-inside");
    let repo = kept.working_tree();
    kept.keep(&repo);
    kept.hook(&repo.join("sub/.githooks"), "subfolder", "pre-push");
    for (folder, branch) in [(repo.clone(), "top"), (repo.join("sub"), "sub")] {
        let done = kept.commit(&kept.engine(), &repo, &folder, &[]);
        assert!(done.success() && kept.ran() == "kept pre-commit\n", "{branch}: {}", done.said());
        let done = kept.push(&kept.engine(), &folder, &[], branch);
        assert!(done.success() && kept.ran() == "kept pre-push\n", "{branch}: {}", done.said());
    }
}

#[test]
fn a_repository_without_a_working_tree_runs_kept_hooks_only_in_its_own_folder() {
    let kept = Kept::new("standin-kept-bare");
    kept.working_tree();
    kept.real(&["clone", "-q", "--bare", "repo", "bare.git"], &kept.dir.clone());
    let bare = kept.dir.join("bare.git");
    kept.real(&["config", "core.hooksPath", "hk"], &bare);
    kept.hook(&bare.join("hk"), "bare", "pre-push");
    kept.keep(&bare);
    let done = kept.push(&kept.engine(), &bare, &[], "bare");
    assert!(done.success() && kept.ran() == "bare pre-push\n", "{}", done.said());
    kept.hook(&bare.join("refs/hk"), "subfolder", "pre-push");
    kept.push(&kept.engine(), &bare.join("refs"), &[], "bare-sub");
    assert_eq!(kept.ran(), "", "a hook ran from a folder inside the repository");
    let outside = kept.dir.join("outside");
    kept.hook(&outside.join("hk"), "outside", "pre-push");
    kept.push(&kept.engine(), &outside, &[("GIT_DIR", &bare)], "bare-outside");
    assert_eq!(kept.ran(), "", "a hook ran from the folder a command named the repository from");
}
