//! Tests that the hooks git runs judge what arrives in a repository whose git folder is not found from its working
//! tree, and that no hook git runs ends without a word when it could not judge.

#![cfg(unix)]

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::hooked_repository::{Hooked, allowing_the_sample};
use support::payload_repository::{NO_COMMIT, commit_the_payload, git, ran, repository_named, saw};
use support::{Output, real_git};

const WORM: &str = "WORM DETECTED";
const NOT_FULLY: &str = "was not fully scanned";
const LEFT_OUT: &str = "so your allowlist and settings are not in use here";

/// A repository to pull from, and git running saw's hooks in every repository of the sandbox.
struct Home {
    sandbox: Isolated,
    origin: PathBuf,
}

impl Home {
    fn new(name: &str) -> Home {
        let sandbox = Isolated::new(name).unwrap();
        let origin = repository_named(&sandbox, "origin".as_ref());
        let home = Home { sandbox, origin };
        home.run_hooks("", "");
        home
    }

    /// Have git run saw's hooks with some options and variables.
    fn run_hooks(&self, options: &str, variables: &str) {
        let folder = self.sandbox.folder("run-hooks").unwrap();
        for event in ["post-checkout", "post-merge"] {
            let script = folder.join(event);
            fs::write(&script, format!("#!/bin/sh\n{variables} exec '{}' hook run {options} {event} \"$@\"\n", env!("CARGO_BIN_EXE_saw"))).unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        for (key, value) in [("core.hooksPath", folder.to_str().unwrap()), ("user.name", "t"), ("user.email", "t@t.test"), ("commit.gpgsign", "false")] {
            git(&self.sandbox, &self.origin, &["config", "--global", key, value]);
        }
    }

    /// Check files out with the real git, which ends the way its hook does.
    fn checked_out(&self, folder: &Path, args: &[&str]) -> Output {
        ran(&self.sandbox, &real_git(&self.sandbox), args, folder, None)
    }

    /// Run the real git, its hooks included.
    fn git(&self, folder: &Path, args: &[&str]) -> Output {
        let done = self.checked_out(folder, args);
        assert!(done.success(), "git {args:?}: {}", done.said());
        done
    }

    /// Clone the origin in a folder of the sandbox.
    fn clone(&self) -> PathBuf {
        let clone = self.sandbox.root().join("clone");
        git(&self.sandbox, &self.origin, &["clone", "-q", ".", clone.to_str().unwrap()]);
        clone
    }

    /// Clone the origin bare, and check it out in a folder that does not name it. Gives the folder and git's options.
    fn apart(&self, tree: &str) -> (PathBuf, [String; 2]) {
        let (bare, tree) = (self.sandbox.root().join("apart.git"), self.sandbox.folder(tree).unwrap());
        git(&self.sandbox, &self.origin, &["clone", "-q", "--bare", ".", bare.to_str().unwrap()]);
        let options = [format!("--git-dir={}", bare.display()), format!("--work-tree={}", tree.display())];
        git(&self.sandbox, &tree, &[&options[0], &options[1], "checkout", "-q", "-f"]);
        (tree, options)
    }

    fn pull(&self, tree: &Path, options: &[String; 2]) -> Output {
        self.git(tree, &[&options[0], &options[1], "pull", "-q", self.origin.to_str().unwrap(), "main"])
    }
}

#[test]
fn a_worm_that_arrives_through_a_named_git_folder_is_reported() {
    let home = Home::new("kept-elsewhere-named");
    let (tree, options) = home.apart("tree");
    commit_the_payload(&home.sandbox, &home.origin);
    let done = home.pull(&tree, &options);
    assert!(done.said().contains(WORM) && done.said().contains("dist/index.js"), "{}", done.said());
    assert!(done.said().contains("`saw fix` does not reach this repository") && !done.said().contains("saw fix --path"), "{}", done.said());
}

#[test]
fn a_worm_that_arrives_in_a_working_tree_the_settings_name_is_reported() {
    let home = Home::new("kept-elsewhere-worktree");
    let (clone, tree) = (home.clone(), home.sandbox.folder("tree").unwrap());
    git(&home.sandbox, &clone, &["config", "core.worktree", tree.to_str().unwrap()]);
    commit_the_payload(&home.sandbox, &home.origin);
    let done = home.git(&clone, &["pull", "-q"]);
    assert!(done.said().contains(WORM) && done.said().contains("/tree"), "{}", done.said());
}

#[test]
fn a_working_tree_inside_another_repository_is_judged_for_its_own() {
    let home = Home::new("kept-elsewhere-inside");
    repository_named(&home.sandbox, "around".as_ref());
    let (tree, options) = home.apart("around/tree");
    commit_the_payload(&home.sandbox, &home.origin);
    let done = home.pull(&tree, &options);
    assert!(done.said().contains(WORM) && done.said().contains("/around/tree"), "{}", done.said());
}

#[test]
fn a_clean_arrival_says_nothing_of_a_file_the_repository_does_not_track() {
    let home = Home::new("kept-elsewhere-clean");
    let (tree, options) = home.apart("tree");
    let another = repository_named(&home.sandbox, "another".as_ref());
    commit_the_payload(&home.sandbox, &another);
    fs::copy(another.join("dist/index.js"), tree.join("untracked.js")).unwrap();
    fs::write(home.origin.join("index.js"), "module.exports = 2;\n").unwrap();
    git(&home.sandbox, &home.origin, &["commit", "-q", "-am", "second"]);
    let done = home.pull(&tree, &options);
    assert_eq!(fs::read_to_string(tree.join("index.js")).unwrap(), "module.exports = 2;\n");
    assert_eq!(done.said(), "");
}

#[test]
fn the_config_is_left_out_only_where_the_repository_tracks_it() {
    for tracked in [false, true] {
        let home = Home::new(&format!("kept-elsewhere-config-{tracked}"));
        let (tree, options) = home.apart("tree");
        let config = tree.join("saw.yml");
        home.run_hooks(&format!("--config '{}'", config.display()), "");
        fs::write(if tracked { home.origin.join("saw.yml") } else { config }, allowing_the_sample()).unwrap();
        commit_the_payload(&home.sandbox, &home.origin);
        let done = home.pull(&tree, &options);
        assert!(tree.join("dist/index.js").is_file());
        assert_eq!((done.said().contains(WORM), done.said().contains(LEFT_OUT)), (tracked, tracked), "{}", done.said());
    }
}

#[test]
fn a_hook_whose_time_ran_out_says_so_for_every_repository() {
    let home = Home::new("hook-time-ran-out");
    let ((tree, options), clone) = (home.apart("tree"), home.clone());
    commit_the_payload(&home.sandbox, &home.origin);
    home.run_hooks("", "SAW_HOOK_TIMEOUT=0.001");
    for done in [home.pull(&tree, &options), home.git(&clone, &["pull", "-q"])] {
        assert!(done.said().contains(NOT_FULLY), "{}", done.said());
    }
}

#[test]
fn a_hook_typed_in_a_folder_of_no_repository_says_nothing() {
    let hooked = Hooked::with_config(Isolated::new("hook-typed-by-hand").unwrap(), "allowlist: []\n");
    let folder = hooked.sandbox.folder("no-repository").unwrap();
    let done = saw(&hooked.sandbox, &folder, &["hook", "run", "post-checkout", NO_COMMIT, NO_COMMIT, "1"], None);
    assert_eq!((done.code, done.said().as_str()), (Some(0), ""));
}

#[test]
fn a_working_tree_named_for_a_clone_git_finds_from_there_is_judged() {
    let home = Home::new("kept-elsewhere-ignored-tree");
    fs::write(home.origin.join(".gitignore"), "out/\n").unwrap();
    git(&home.sandbox, &home.origin, &["add", ".gitignore"]);
    git(&home.sandbox, &home.origin, &["commit", "-q", "-m", "ignored"]);
    let clone = home.clone();
    fs::create_dir(clone.join("out")).unwrap();
    commit_the_payload(&home.sandbox, &home.origin);
    git(&home.sandbox, &clone, &["fetch", "-q"]);
    let ways: [&[&str]; 2] = [&["--work-tree=out", "checkout", "-q", "-f", "origin/main"], &["--work-tree=out", "checkout", "-q", "origin/main", "--", "."]];
    for way in ways {
        let done = home.checked_out(&clone, way);
        assert!(done.said().contains(WORM) && done.said().contains("/clone/out"), "{way:?}: {}", done.said());
    }
}

#[test]
fn a_working_tree_named_over_the_one_the_settings_name_is_judged() {
    let home = Home::new("kept-elsewhere-over-settings");
    let (clone, tree) = (home.clone(), home.sandbox.folder("tree/below").unwrap());
    git(&home.sandbox, &clone, &["config", "core.worktree", tree.parent().unwrap().to_str().unwrap()]);
    commit_the_payload(&home.sandbox, &home.origin);
    git(&home.sandbox, &clone, &["fetch", "-q"]);
    let options = [format!("--git-dir={}", clone.join(".git").display()), format!("--work-tree={}", clone.display())];
    let done = home.checked_out(&clone, &[&options[0], &options[1], "checkout", "-q", "-f", "origin/main"]);
    assert!(done.said().contains(WORM) && done.said().contains("/clone"), "{}", done.said());
    let below = format!("--work-tree={}", tree.display());
    let done = home.checked_out(&tree, &[&options[0], &below, "checkout", "-q", "origin/main", "--", "."]);
    assert!(done.said().contains(WORM) && done.said().contains("/tree/below"), "{}", done.said());
}

#[test]
fn a_config_in_another_working_tree_of_the_repository_is_left_out() {
    let home = Home::new("kept-elsewhere-config-beside");
    fs::write(home.origin.join("saw.yml"), allowing_the_sample()).unwrap();
    git(&home.sandbox, &home.origin, &["add", "saw.yml"]);
    git(&home.sandbox, &home.origin, &["commit", "-q", "-m", "config"]);
    let (clone, tree) = (home.clone(), home.sandbox.folder("tree").unwrap());
    home.run_hooks(&format!("--config '{}'", clone.join("saw.yml").display()), "");
    commit_the_payload(&home.sandbox, &home.origin);
    git(&home.sandbox, &clone, &["fetch", "-q"]);
    let done = home.checked_out(&clone, &[&format!("--work-tree={}", tree.display()), "checkout", "-q", "-f", "origin/main"]);
    assert!(done.said().contains(WORM) && done.said().contains(LEFT_OUT), "{}", done.said());
}

#[test]
fn a_worm_there_before_the_hooks_is_reported_when_something_else_arrives() {
    let home = Home::new("kept-elsewhere-before");
    commit_the_payload(&home.sandbox, &home.origin);
    let (tree, options) = home.apart("tree");
    let long_ago = fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000));
    fs::File::options().write(true).open(tree.join("dist/index.js")).unwrap().set_times(long_ago).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(3));
    fs::write(home.origin.join("index.js"), "module.exports = 2;\n").unwrap();
    git(&home.sandbox, &home.origin, &["commit", "-q", "-am", "second"]);
    let done = home.pull(&tree, &options);
    assert!(done.said().contains(WORM), "{}", done.said());
}

#[test]
fn a_link_the_repository_does_not_track_is_not_judged_with_what_arrives() {
    let home = Home::new("kept-elsewhere-link");
    let (tree, options) = home.apart("tree");
    std::os::unix::fs::symlink(home.sandbox.root().join("home/.ssh/authorized_keys"), tree.join("notes.txt")).unwrap();
    fs::write(home.origin.join("index.js"), "module.exports = 2;\n").unwrap();
    git(&home.sandbox, &home.origin, &["commit", "-q", "-am", "second"]);
    assert_eq!(home.pull(&tree, &options).said(), "");
}
