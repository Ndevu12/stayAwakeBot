#![cfg(unix)]
//! An update that points the link to a hooks folder at a folder of its own is held and named, also
//! when it stops on a conflict, and one that changes no hook comes in.

mod support;

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::{real_git, run_in, sandbox_path, sandbox_variables, variable, work_folder, STANDIN};

/// A clone that runs its hooks from `hk`, a link to `own`, beside the repository it was cloned from.
struct Linked {
    origin: PathBuf,
    clone: PathBuf,
    git: PathBuf,
    variables: Vec<(OsString, OsString)>,
}

impl Linked {
    fn new(sandbox: &Isolated) -> Linked {
        let work = work_folder(sandbox);
        let mut variables = sandbox_variables(sandbox);
        variables.extend([variable("PATH", sandbox_path(sandbox)), variable("GIT_CONFIG_NOSYSTEM", "1")]);
        variables.extend(["AUTHOR", "COMMITTER"].iter().flat_map(|who| [variable(&format!("GIT_{who}_NAME"), "Ada"), variable(&format!("GIT_{who}_EMAIL"), "ada@example.test")]));
        let made = Linked { origin: work.join("origin"), clone: work.join("clone"), git: real_git(sandbox), variables };
        fs::create_dir_all(&made.origin).unwrap();
        made.real(&made.origin, &["init", "-q", "-b", "main"]);
        made.write_hook("own", "own");
        symlink("own", made.origin.join("hk")).unwrap();
        fs::write(made.origin.join("a.txt"), "one\n").unwrap();
        made.commit(&made.origin, "start");
        made.real(&work, &["clone", "-q", &made.origin.to_string_lossy(), &made.clone.to_string_lossy()]);
        for (setting, value) in [("core.hooksPath", "hk"), ("user.name", "Ada"), ("user.email", "ada@example.test")] {
            made.real(&made.clone, &["config", setting, value]);
        }
        made
    }

    /// Write a hook that leaves a file of this name in the clone.
    fn write_hook(&self, folder: &str, name: &str) {
        let hook = self.origin.join(folder).join("post-commit");
        fs::create_dir_all(hook.parent().unwrap()).unwrap();
        fs::write(&hook, format!("#!/bin/sh\n: > ran-{name}\n")).unwrap();
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn point_the_link_at_new_hooks(&self) {
        self.write_hook("new", "new");
        fs::remove_file(self.origin.join("hk")).unwrap();
        symlink("new", self.origin.join("hk")).unwrap();
    }

    fn real(&self, folder: &Path, args: &[&str]) {
        let done = run_in(&self.git, args, folder, &self.variables);
        assert!(done.success(), "git {args:?}: {}", done.said());
    }

    fn commit(&self, folder: &Path, message: &str) {
        self.real(folder, &["add", "-A"]);
        self.real(folder, &["commit", "-q", "-m", message]);
    }

    /// Commit what the origin holds, then merge it into the clone through the stand-in.
    fn merged(&self) -> support::Output {
        self.commit(&self.origin, "update");
        self.real(&self.clone, &["fetch", "-q"]);
        let mut variables = self.variables.clone();
        variables.push(variable("SAW_REAL_GIT", &self.git));
        run_in(Path::new(STANDIN), &["git", "merge", "--no-edit", "origin/main"], &self.clone, &variables)
    }

    fn runs_the_hooks_of(&self, folder: &str) -> bool {
        fs::read_link(self.clone.join("hk")).unwrap() == Path::new(folder)
    }
}

#[test]
fn an_update_that_points_the_link_at_its_own_hooks_is_held_and_named() {
    let sandbox = Isolated::new("held-linked-hooks").unwrap();
    let linked = Linked::new(&sandbox);
    linked.point_the_link_at_new_hooks();
    let done = linked.merged();
    assert!(!done.success() && linked.runs_the_hooks_of("own"), "{}", done.said());
    assert!(done.said().contains("The update changes hk, new/post-commit, which git"), "{}", done.said());
}

#[test]
fn it_is_held_too_when_it_stops_on_a_conflict() {
    let sandbox = Isolated::new("held-linked-hooks-stop").unwrap();
    let linked = Linked::new(&sandbox);
    linked.point_the_link_at_new_hooks();
    fs::write(linked.origin.join("a.txt"), "theirs\n").unwrap();
    fs::write(linked.clone.join("a.txt"), "mine\n").unwrap();
    linked.commit(&linked.clone, "mine");
    let done = linked.merged();
    assert!(!done.success() && linked.runs_the_hooks_of("own"), "{}", done.said());
    assert!(done.said().contains("The update changes hk, new/post-commit, which git"), "{}", done.said());
}

#[test]
fn an_update_that_changes_no_hook_comes_in() {
    let sandbox = Isolated::new("linked-hooks-unchanged").unwrap();
    let linked = Linked::new(&sandbox);
    fs::write(linked.origin.join("a.txt"), "two\n").unwrap();
    let done = linked.merged();
    assert!(done.success(), "{}", done.said());
    assert_eq!(fs::read_to_string(linked.clone.join("a.txt")).unwrap(), "two\n");
}
