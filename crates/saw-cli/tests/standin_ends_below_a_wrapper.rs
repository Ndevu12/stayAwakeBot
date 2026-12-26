#![cfg(unix)]
//! A script of the user's own under git's name that runs git by name in turn reaches the real git
//! through the stand-in, and the check stays on below it.

mod support;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::programs::placed_copy::{turn_on_in, turned_on_in};
use saw_platform::sandbox::{Isolated, plant_program};
use support::{linked_as, real_git, run_in, sandbox_variables, script, took, variable, work_folder, Output, STANDIN};

/// Put a script that runs a tool by name in turn in a folder of its own. It stops by itself after many runs.
fn wrapper(sandbox: &Isolated, folder: &str, tool: &str) -> PathBuf {
    let wrapper = sandbox.folder(folder).unwrap().join(tool);
    let log = sandbox.root().join("runs.log");
    script(&wrapper, &format!("#!/bin/sh\necho {folder} >> {log:?}\n[ $(/usr/bin/wc -l < {log:?}) -gt 200 ] && exit 99\n{tool} \"$@\"\n"));
    wrapper
}

/// Copy the stand-in under git's name in a folder of its own, its check turned on by the mark beside it.
fn marked(sandbox: &Isolated) -> PathBuf {
    let copy = sandbox.folder("marked").unwrap().join("git");
    plant_program(&copy, fs::read(STANDIN).unwrap(), 0o755).unwrap();
    turn_on_in(copy.parent().unwrap()).unwrap();
    copy
}

/// Run a stand-in with these folders after its own on PATH, its check on in the shell when it is no marked copy.
fn checked(sandbox: &Isolated, standin: &Path, then: &[&Path], more: &[(OsString, OsString)], args: &[&str]) -> Output {
    let path = std::env::join_paths([standin.parent().unwrap()].iter().chain(then)).unwrap();
    let mut variables = sandbox_variables(sandbox);
    variables.push(variable("PATH", path));
    variables.extend((!standin.parent().is_some_and(turned_on_in)).then(|| variable("SAW_GOVERN_SYSTEM", "1")));
    variables.extend(more.iter().cloned());
    run_in(standin, args, &work_folder(sandbox), &variables)
}

fn runs(sandbox: &Isolated) -> String {
    took(&sandbox.root().join("runs.log")).unwrap_or_default()
}

#[test]
fn each_wrapper_runs_once_and_then_the_real_git() {
    let sandbox = Isolated::new("standin-wrapper-once").unwrap();
    let (standin, git) = (linked_as(&sandbox, "git"), real_git(&sandbox));
    let (one, two) = (wrapper(&sandbox, "one", "git"), wrapper(&sandbox, "two", "git"));
    let folders = [one.parent().unwrap(), two.parent().unwrap(), git.parent().unwrap()];
    for standin in [&standin, &marked(&sandbox)] {
        let done = checked(&sandbox, standin, &folders, &[], &["--version"]);
        assert!(done.success() && done.stdout.starts_with(b"git version"), "{}", done.said());
        assert_eq!(runs(&sandbox), "one\ntwo\n");
    }
    let done = checked(&sandbox, &standin, &folders[2..], &[variable("SAW_REAL_GIT", &one)], &["--version"]);
    assert!(done.success() && done.stdout.starts_with(b"git version"), "{}", done.said());
    assert_eq!(runs(&sandbox), "one\n");
}

#[test]
fn a_wrapper_with_no_git_behind_it_ends_with_the_reason() {
    let sandbox = Isolated::new("standin-wrapper-alone").unwrap();
    let one = wrapper(&sandbox, "one", "git");
    let shell = sandbox.folder("shell").unwrap();
    for tool in ["sh"] {
        std::os::unix::fs::symlink(Path::new("/bin").join(tool), shell.join(tool)).unwrap();
    }
    let done = checked(&sandbox, &linked_as(&sandbox, "git"), &[one.parent().unwrap(), &shell], &[], &["--version"]);
    assert!(!done.success() && done.said().contains("could not find the real git"), "{}", done.said());
    assert_eq!(runs(&sandbox), "one\n");
}

#[test]
fn a_gh_wrapper_reaches_the_real_gh() {
    let sandbox = Isolated::new("standin-wrapper-gh").unwrap();
    let (one, git) = (wrapper(&sandbox, "one", "gh"), real_git(&sandbox));
    let tools = sandbox.folder("tools").unwrap();
    script(&tools.join("gh"), "#!/bin/sh\necho the real gh\n");
    let done = checked(&sandbox, &linked_as(&sandbox, "gh"), &[one.parent().unwrap(), &tools, git.parent().unwrap()], &[], &["--version"]);
    assert_eq!(done.stdout, b"the real gh\n", "{}", done.said());
    assert_eq!(runs(&sandbox), "one\n");
}

#[test]
fn an_update_below_a_wrapper_and_one_in_the_users_own_hook_are_checked() {
    let sandbox = Isolated::new("standin-wrapper-checked").unwrap();
    let (standin, one, git, here) = (linked_as(&sandbox, "git"), wrapper(&sandbox, "one", "git"), real_git(&sandbox), work_folder(&sandbox));
    let folders = [one.parent().unwrap(), git.parent().unwrap()];
    for standin in [&standin, &marked(&sandbox)] {
        let said = checked(&sandbox, standin, &folders, &[], &["clone", "/nothing-is-here", "arrived"]).said();
        assert!(said.contains("git did not run"), "{said}");
        runs(&sandbox);
    }
    assert!(run_in(&git, &["init", "-q"], &here, &sandbox_variables(&sandbox)).success());
    let log = sandbox.root().join("hook.log");
    let hooks = sandbox.folder("hooks").unwrap();
    assert!(run_in(&git, &["config", "--global", "core.hooksPath", hooks.to_str().unwrap()], &here, &sandbox_variables(&sandbox)).success());
    script(&hooks.join("post-commit"), &format!("#!/bin/sh\n({standin:?} --version; {standin:?} clone /nothing-is-here arrived) >> {log:?} 2>&1\n"));
    let who = ["GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"].map(|name| variable(name, "t@t"));
    let hook_with = |then: &[&Path]| {
        runs(&sandbox);
        let done = checked(&sandbox, &standin, then, &who, &["commit", "-q", "--allow-empty", "-m", "one"]);
        took(&log).unwrap_or_else(|| panic!("the hook did not run: {}", done.said()))
    };
    let (with_a_wrapper, without) = (hook_with(&folders), hook_with(&folders[1..]));
    assert!(without.contains("git version") && without.contains("git did not run"), "{without}");
    assert_eq!(with_a_wrapper, without);
}

#[test]
fn what_saw_runs_itself_to_check_an_update_ends_below_a_wrapper() {
    let sandbox = Isolated::new("standin-wrapper-saws-own").unwrap();
    let (one, git, here) = (wrapper(&sandbox, "one", "git"), real_git(&sandbox), work_folder(&sandbox));
    let folders = [one.parent().unwrap(), git.parent().unwrap()];
    let who = ["GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"].map(|name| variable(name, "t@t"));
    let variables = [sandbox_variables(&sandbox), who.to_vec()].concat();
    for args in [&["init", "-q", "-b", "main"][..], &["commit", "-q", "--allow-empty", "-m", "one"], &["branch", "update"], &["remote", "add", "origin", "."]] {
        assert!(run_in(&git, args, &here, &variables).success());
    }
    for standin in [linked_as(&sandbox, "git"), marked(&sandbox)] {
        let said = |then: &[&Path]| checked(&sandbox, &standin, then, &who, &["pull", "origin", "update"]).said();
        let without = said(&folders[1..]);
        assert!(without.contains("git did not run"), "{without}");
        assert_eq!(said(&folders), without, "{}", standin.display());
        assert!(!runs(&sandbox).is_empty(), "saw's own reads go through the wrapper");
    }
}
