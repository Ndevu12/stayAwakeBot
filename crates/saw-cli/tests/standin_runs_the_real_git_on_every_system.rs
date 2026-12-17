#![cfg(unix)]
//! The stand-in runs the real git in its place with git's output and exit code unchanged, never itself
//! under another name first on PATH and never a program in the folder it runs in.

mod support;

use std::ffi::OsString;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use std::time::Duration;

use support::{linked_as, real_git, run_in, run_within, sandbox_variables, script, took, variable, work_folder, Output, STANDIN};

fn as_git(sandbox: &Isolated, program: &Path, here: &Path, path: OsString, args: &[&str]) -> Output {
    let mut variables = sandbox_variables(sandbox);
    variables.extend([variable("PATH", path), variable("GIT_CEILING_DIRECTORIES", here.parent().unwrap())]);
    run_in(program, args, here, &variables)
}

#[test]
fn git_output_and_exit_code_come_back_unchanged() {
    let sandbox = Isolated::new("standin-real-git-unchanged").unwrap();
    let (git, here) = (real_git(&sandbox), work_folder(&sandbox));
    let path = OsString::from(git.parent().unwrap());
    for args in [&["--version"][..], &["rev-parse", "--verify", "no-such-thing"]] {
        let direct = as_git(&sandbox, &git, &here, path.clone(), args);
        let through = as_git(&sandbox, &linked_as(&sandbox, "git"), &here, path.clone(), args);
        assert_eq!((through.code, &through.stdout, &through.stderr), (direct.code, &direct.stdout, &direct.stderr), "{args:?}");
    }
}

#[test]
fn other_names_for_the_standin_first_on_path_are_passed_over() {
    let sandbox = Isolated::new("standin-real-git-other-names").unwrap();
    let (git, here) = (real_git(&sandbox), work_folder(&sandbox));
    let other = sandbox.folder("other-names").unwrap();
    std::os::unix::fs::symlink(STANDIN, other.join("git")).unwrap();
    let path = std::env::join_paths([other.as_path(), git.parent().unwrap()]).unwrap();
    let through = as_git(&sandbox, &linked_as(&sandbox, "git"), &here, path, &["--version"]);
    assert!(through.success(), "{}", through.said());
    assert_eq!(through.stdout, as_git(&sandbox, &git, &here, git.parent().unwrap().into(), &["--version"]).stdout);
}

#[test]
fn a_git_in_the_folder_it_runs_in_is_never_run() {
    let sandbox = Isolated::new("standin-real-git-folder").unwrap();
    let (git, here) = (real_git(&sandbox), work_folder(&sandbox));
    let marker = here.join("planted.log");
    script(&here.join("git"), &format!("#!/bin/sh\necho planted >> {marker:?}\n"));
    for path in [format!(":{}", git.parent().unwrap().display()), format!(".:{}", git.parent().unwrap().display())] {
        let through = as_git(&sandbox, &linked_as(&sandbox, "git"), &here, path.clone().into(), &["--version"]);
        assert!(through.success(), "{path}: {}", through.said());
        assert_eq!(took(&marker), None, "{path}: the git in the folder ran");
    }
}

#[test]
fn a_second_standin_ahead_of_the_real_git_is_passed_over_and_git_finishes() {
    let sandbox = Isolated::new("standin-real-git-second-copy").unwrap();
    let (git, here) = (real_git(&sandbox), work_folder(&sandbox));
    let copy = sandbox.folder("copy").unwrap().join("saw-git-standin");
    std::fs::copy(STANDIN, &copy).unwrap();
    let second = sandbox.folder("second").unwrap();
    std::os::unix::fs::symlink(&copy, second.join("git")).unwrap();
    let ours = linked_as(&sandbox, "git");
    let path = std::env::join_paths([ours.parent().unwrap(), second.as_path(), git.parent().unwrap()]).unwrap();
    let mut variables = sandbox_variables(&sandbox);
    variables.push(variable("PATH", path));
    let expected = as_git(&sandbox, &git, &here, git.parent().unwrap().into(), &["--version"]).stdout;
    for program in [ours, second.join("git")] {
        let through = run_within(&program, &["--version"], &here, &variables, Duration::from_secs(30));
        let through = through.unwrap_or_else(|| panic!("{}: the stand-ins ran each other instead of git", program.display()));
        assert!(through.success(), "{}", through.said());
        assert_eq!(through.stdout, expected, "{}", program.display());
    }
}
