//! Tests for running programs.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use saw_platform::programs::*;

fn sh(script: &str, timeout: Duration) -> Invocation {
    Invocation {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), script.into()],
        env: BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]),
        timeout,
        ..Invocation::default()
    }
}

#[test]
fn a_program_that_runs_too_long_is_stopped_and_is_an_error() {
    let started = Instant::now();
    let answer = run(&sh("sleep 5", Duration::from_millis(200)));
    assert!(matches!(answer, Err(RunError::TimedOut(_))));
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn a_program_that_cannot_start_is_an_error() {
    let missing = Invocation { program: "/no/such/program".into(), timeout: Duration::from_secs(5), ..Invocation::default() };
    assert!(matches!(run(&missing), Err(RunError::NotStarted(_))));
}

#[test]
fn output_input_and_exit_code_are_kept() {
    let mut echo = sh("cat; echo err >&2; exit 3", Duration::from_secs(5));
    echo.stdin = Some(b"fed".to_vec());
    let done = run(&echo).unwrap();
    assert_eq!((done.code, done.stdout.as_slice(), done.stderr.as_slice()), (Some(3), &b"fed"[..], &b"err\n"[..]));
}

#[test]
fn output_held_open_by_a_child_left_running_ends_at_the_time_limit() {
    let started = Instant::now();
    let answer = run(&sh("sleep 5 & echo started", Duration::from_millis(300)));
    assert!(matches!(answer, Err(RunError::TimedOut(_))));
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn only_the_environment_saw_chose_is_seen() {
    let done = run(&sh("echo \"[$HOME]\"", Duration::from_secs(5))).unwrap();
    assert_eq!(done.stdout, b"[]\n");
}

#[test]
fn a_variable_that_is_not_utf8_reaches_the_program_unchanged() {
    use std::os::unix::ffi::OsStringExt;
    let mut given = sh("printf %s \"$SAW_PROBE_VARIABLE\"", Duration::from_secs(5));
    given.env.insert("SAW_PROBE_VARIABLE".into(), std::ffi::OsString::from_vec(b"a\xff\x80b".to_vec()));
    assert_eq!(run(&given).unwrap().stdout, b"a\xff\x80b");
}

#[test]
fn a_program_named_through_the_working_folder_is_never_started() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = saw_platform::sandbox::Isolated::new("working-folder-program").unwrap();
    let repository = sandbox.folder("repository").unwrap();
    let planted = repository.join("planted");
    std::fs::write(&planted, "#!/bin/sh\ntouch ran\n").unwrap();
    std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o755)).unwrap();
    let invocation = Invocation { program: "./planted".into(), cwd: Some(repository.clone()), timeout: Duration::from_secs(5), ..Invocation::default() };
    assert!(matches!(run(&invocation), Err(RunError::NotStarted(error)) if error.kind() == std::io::ErrorKind::NotFound));
    assert!(!repository.join("ran").exists());
}

#[test]
fn a_program_given_by_name_starts_from_an_absolute_path_folder() {
    let mut by_name = sh("exit 3", Duration::from_secs(5));
    by_name.program = "sh".into();
    assert_eq!(run(&by_name).unwrap().code, Some(3));
}
