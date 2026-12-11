//! Tests for reading a program's output while it runs.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read};
use std::time::{Duration, Instant};

use saw_platform::programs::streaming::start;
use saw_platform::programs::{Invocation, RunError};

fn sh(script: &str, timeout: Duration) -> Invocation {
    Invocation {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), script.into()],
        env: BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string())]),
        timeout,
        ..Invocation::default()
    }
}

#[test]
fn every_byte_arrives_and_a_clean_exit_is_finished() {
    let mut stream = start(&sh("head -c 300000 /dev/zero | tr '\\000' a", Duration::from_secs(10))).unwrap();
    let mut read = Vec::new();
    stream.read_to_end(&mut read).unwrap();
    assert_eq!((read.len(), read.iter().all(|byte| *byte == b'a')), (300_000, true));
    assert!(start(&sh("echo done", Duration::from_secs(10))).unwrap().finished());
}

#[test]
fn a_program_that_fails_is_never_finished() {
    assert!(!start(&sh("echo partial; exit 2", Duration::from_secs(10))).unwrap().finished());
}

#[test]
fn input_is_fed_to_the_program() {
    let mut fed = sh("cat", Duration::from_secs(10));
    fed.stdin = Some(b"fed".to_vec());
    let mut read = String::new();
    start(&fed).unwrap().read_to_string(&mut read).unwrap();
    assert_eq!(read, "fed");
}

#[test]
fn a_read_that_waits_past_the_time_limit_fails() {
    let started = Instant::now();
    let mut stream = start(&sh("sleep 5", Duration::from_millis(200))).unwrap();
    let error = stream.read(&mut [0; 16]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn a_stream_dropped_part_way_stops_its_program() {
    let started = Instant::now();
    let mut stream = start(&sh("yes", Duration::from_secs(10))).unwrap();
    let mut first = [0; 4096];
    stream.read_exact(&mut first).unwrap();
    drop(stream);
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn a_program_that_cannot_start_is_an_error() {
    let missing = Invocation { program: "/no/such/program".into(), timeout: Duration::from_secs(5), ..Invocation::default() };
    assert!(matches!(start(&missing), Err(RunError::NotStarted(_))));
}
