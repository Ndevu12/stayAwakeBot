#![cfg(unix)]
//! A script of the user's own under git's name that runs git by name in turn reaches the real git
//! through the stand-in, and the check stays on below it.

mod support;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::{linked_as, real_git, run_in, sandbox_variables, script, took, variable, work_folder, Output};

/// Put a script that runs a tool by name in turn in a folder of its own. It stops by itself after many runs.
fn wrapper(sandbox: &Isolated, folder: &str, tool: &str) -> PathBuf {
    let wrapper = sandbox.folder(folder).unwrap().join(tool);
    let log = sandbox.root().join("runs.log");
    script(&wrapper, &format!("#!/bin/sh\necho {folder} >> {log:?}\n[ $(wc -l < {log:?}) -gt 40 ] && exit 99\n{tool} \"$@\"\n"));
    wrapper
}

/// Run a stand-in with these folders after its own on PATH and its check on in the shell.
fn checked(sandbox: &Isolated, standin: &Path, then: &[&Path], more: &[(OsString, OsString)], args: &[&str]) -> Output {
    let path = std::env::join_paths([standin.parent().unwrap()].iter().chain(then)).unwrap();
    let mut variables = sandbox_variables(sandbox);
    variables.extend([variable("PATH", path), variable("SAW_GOVERN_SYSTEM", "1")]);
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
    let done = checked(&sandbox, &standin, &folders, &[], &["--version"]);
    assert!(done.success() && done.stdout.starts_with(b"git version"), "{}", done.said());
    assert_eq!(runs(&sandbox), "one\ntwo\n");
    let done = checked(&sandbox, &standin, &folders[2..], &[variable("SAW_REAL_GIT", &one)], &["--version"]);
    assert!(done.success() && done.stdout.starts_with(b"git version"), "{}", done.said());
    assert_eq!(runs(&sandbox), "one\n");
}

#[test]
fn a_wrapper_with_no_git_behind_it_ends_with_the_reason() {
    let sandbox = Isolated::new("standin-wrapper-alone").unwrap();
    let one = wrapper(&sandbox, "one", "git");
    let shell = sandbox.folder("shell").unwrap();
    for tool in ["sh", "wc"] {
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
    let said = checked(&sandbox, &standin, &folders, &[], &["clone", "/nothing-is-here", "arrived"]).said();
    assert!(said.contains("git did not run"), "{said}");
    assert!(run_in(&git, &["init", "-q"], &here, &sandbox_variables(&sandbox)).success());
    let log = sandbox.root().join("hook.log");
    let hooks = sandbox.folder("hooks").unwrap();
    assert!(run_in(&git, &["config", "--global", "core.hooksPath", hooks.to_str().unwrap()], &here, &sandbox_variables(&sandbox)).success());
    script(&hooks.join("post-commit"), &format!("#!/bin/sh\n({standin:?} --version; {standin:?} clone /nothing-is-here arrived) >> {log:?} 2>&1\n"));
    let who = ["GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"].map(|name| variable(name, "t@t"));
    let hook_with = |then: &[&Path]| {
        let done = checked(&sandbox, &standin, then, &who, &["commit", "-q", "--allow-empty", "-m", "one"]);
        took(&log).unwrap_or_else(|| panic!("the hook did not run: {}", done.said()))
    };
    let (with_a_wrapper, without) = (hook_with(&folders), hook_with(&folders[1..]));
    assert!(without.contains("git version") && without.contains("git did not run"), "{without}");
    assert_eq!(with_a_wrapper, without);
}
