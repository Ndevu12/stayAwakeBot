#![cfg(unix)]
//! A gh command that brings files, typed where the stand-in comes first on PATH, runs the real gh
//! once in saw's copy, and that gh reaches the real git.

mod support;

use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::time::Duration;

use saw_platform::programs::placed_copy::turn_on_in;
use saw_platform::sandbox::{Isolated, plant_program};
use support::{linked_as, real_git, run_in, run_within, sandbox_variables, script, took, variable, work_folder, STANDIN};

/// Check out a pull request through a stand-in gh. Gives how the real gh ran, with the git it found,
/// and what the stand-in said.
fn gh_checkout(sandbox: &Isolated, standin: &Path, turned_on: &[(OsString, OsString)]) -> (Option<String>, String) {
    let here = work_folder(sandbox);
    let git = real_git(sandbox);
    let mut variables = sandbox_variables(sandbox);
    variables.extend(["GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"].map(|name| variable(name, "t@t")));
    for args in [&["init", "-q"][..], &["commit", "-q", "--allow-empty", "-m", "one"], &["remote", "add", "origin", "https://github.com/o/r.git"]] {
        assert!(run_in(&git, args, &here, &variables).success());
    }
    let (tools, log) = (sandbox.folder("tools").unwrap(), sandbox.root().join("gh.log"));
    script(&tools.join("gh"), &format!("#!/bin/sh\necho \"$* with $(command -v git)\" >> {log:?}\n"));
    let path = std::env::join_paths([standin.parent().unwrap(), &tools, git.parent().unwrap()]).unwrap();
    variables.push(variable("PATH", path));
    variables.extend(turned_on.iter().cloned());
    let done = run_within(standin, &["pr", "checkout", "1"], &here, &variables, Duration::from_secs(60)).expect("the gh checkout finished");
    (took(&log), done.said())
}

#[test]
fn in_a_shell_the_check_is_on_in() {
    let sandbox = Isolated::new("standin-gh-shell").unwrap();
    linked_as(&sandbox, "git");
    let (ran, said) = gh_checkout(&sandbox, &linked_as(&sandbox, "gh"), &[variable("SAW_GOVERN_SYSTEM", "1")]);
    let ran = ran.unwrap_or_else(|| panic!("the real gh did not run: {said}"));
    assert_eq!(ran.lines().count(), 1, "{ran}");
    assert!(ran.starts_with("pr checkout 1 with "), "{ran}");
}

#[test]
fn past_a_folder_a_mark_turns_on() {
    let sandbox = Isolated::new("standin-gh-mark").unwrap();
    let placed = sandbox.folder("placed").unwrap();
    for tool in ["git", "gh"] {
        plant_program(placed.join(tool), fs::read(STANDIN).unwrap(), 0o755).unwrap();
    }
    turn_on_in(&placed).unwrap();
    let (ran, said) = gh_checkout(&sandbox, &placed.join("gh"), &[]);
    let ran = ran.unwrap_or_else(|| panic!("the real gh did not run: {said}"));
    assert_eq!(ran.trim_end(), format!("pr checkout 1 with {}", real_git(&sandbox).display()), "{said}");
}
