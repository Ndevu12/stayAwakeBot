#![cfg(unix)]
//! An argument that is not text reaches the real git byte for byte, and is refused under governed
//! git, never crashing the stand-in.

mod support;

use std::ffi::OsString;
use std::fs;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use support::{Output, linked_as, run_in, sandbox_variables, script, variable, work_folder};

/// Start the stand-in through a shell that makes `caf\xe9.txt`, a name that is not text, its
/// second argument after `command`.
fn standin_with_a_name_not_text(sandbox: &Isolated, dir: &Path, command: &str, extra: &[(OsString, OsString)]) -> Output {
    let real = dir.join("real-git");
    script(&real, &format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > {:?}\n", dir.join("real.log")));
    let mut variables = sandbox_variables(sandbox);
    variables.extend([variable("SAW_REAL_GIT", &real), variable("PATH", "/usr/bin:/bin")]);
    variables.extend(extra.iter().cloned());
    let standin = linked_as(sandbox, "git").display().to_string();
    let line = format!("E=$(printf 'caf\\351.txt'); exec \"$0\" {command} \"$E\"");
    run_in(Path::new("/bin/sh"), &["-c", &line, &standin], dir, &variables)
}

#[test]
fn an_argument_that_is_not_text_reaches_git_as_typed() {
    let sandbox = Isolated::new("standin-not-text").unwrap();
    let dir = work_folder(&sandbox);
    let done = standin_with_a_name_not_text(&sandbox, &dir, "add", &[]);
    assert!(done.success(), "{}", done.said());
    assert_eq!(fs::read(dir.join("real.log")).unwrap(), b"add\ncaf\xe9.txt\n".to_vec());
}

#[test]
fn an_argument_that_is_not_text_is_refused_under_governed_git() {
    let sandbox = Isolated::new("standin-not-text-governed").unwrap();
    let dir = work_folder(&sandbox);
    let done = standin_with_a_name_not_text(&sandbox, &dir, "pull", &[variable("SAW_GOVERN_HOLDING", dir.join("holding"))]);
    assert!(!done.success());
    assert!(done.said().contains("could not be checked"), "{}", done.said());
    assert!(!dir.join("real.log").exists(), "git ran for a command that could not be checked");
}
