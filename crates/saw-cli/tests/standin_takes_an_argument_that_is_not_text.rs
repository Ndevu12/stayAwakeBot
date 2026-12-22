#![cfg(unix)]
//! An argument that is not text reaches the real git byte for byte, and is refused under governed
//! git, never crashing the stand-in.

mod support;

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::process::Command;

use saw_platform::sandbox::Isolated;
use support::{linked_as, sandbox_variables, script, work_folder};

fn not_text() -> OsString {
    OsString::from_vec(b"caf\xe9.txt".to_vec())
}

#[test]
fn an_argument_that_is_not_text_reaches_git_as_typed() {
    let sandbox = Isolated::new("standin-not-text").unwrap();
    let dir = work_folder(&sandbox);
    let log = dir.join("real.log");
    let real = dir.join("real-git");
    script(&real, &format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > {log:?}\n"));
    let done = Command::new(linked_as(&sandbox, "git"))
        .arg("add")
        .arg(not_text())
        .current_dir(&dir)
        .env_clear()
        .envs(sandbox_variables(&sandbox))
        .env("SAW_REAL_GIT", &real)
        .env("PATH", &dir)
        .output()
        .unwrap();
    assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
    assert_eq!(fs::read(&log).unwrap(), b"add\ncaf\xe9.txt\n".to_vec());
}

#[test]
fn an_argument_that_is_not_text_is_refused_under_governed_git() {
    let sandbox = Isolated::new("standin-not-text-governed").unwrap();
    let dir = work_folder(&sandbox);
    let log = dir.join("real.log");
    let real = dir.join("real-git");
    script(&real, &format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > {log:?}\n"));
    let done = Command::new(linked_as(&sandbox, "git"))
        .arg("pull")
        .arg(not_text())
        .current_dir(&dir)
        .env_clear()
        .envs(sandbox_variables(&sandbox))
        .env("SAW_REAL_GIT", &real)
        .env("PATH", &dir)
        .env("SAW_GOVERN_HOLDING", dir.join("holding"))
        .output()
        .unwrap();
    assert!(!done.status.success());
    assert!(String::from_utf8_lossy(&done.stderr).contains("could not be checked"), "{}", String::from_utf8_lossy(&done.stderr));
    assert!(!log.exists(), "git ran for a command that could not be checked");
}
