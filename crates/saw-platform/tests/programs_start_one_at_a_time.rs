#![cfg(target_os = "macos")]
//! On macOS a program saw starts, and a pipe it makes, wait while another start holds the lock,
//! whichever way saw starts the program.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use saw_platform::programs::one_at_a_time::starting;
use saw_platform::programs::planted_program::plant_program;
use saw_platform::programs::secret_pipe::run_reading_secret;
use saw_platform::programs::{attached, run, run_on_terminal, streaming, Invocation};
use saw_platform::sandbox::Isolated;

const HELD: Duration = Duration::from_millis(400);

fn named(program: &str, args: &[&str]) -> Invocation {
    let env = BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]);
    Invocation { program: program.into(), args: args.iter().map(|arg| arg.to_string()).collect(), env, timeout: Duration::from_secs(30), ..Invocation::default() }
}

/// Start a program one way while the lock is held, and tell whether it finished before the lock
/// was let go.
fn finished_while_held(start: Box<dyn FnOnce() + Send>) -> bool {
    let held = starting();
    let (done, finished) = mpsc::channel();
    let runner = thread::spawn(move || {
        start();
        let _ = done.send(());
    });
    let early = finished.recv_timeout(HELD).is_ok();
    drop(held);
    runner.join().unwrap();
    early
}

#[test]
fn each_way_saw_starts_a_program_waits_for_the_start_before_it() {
    let isolated = Isolated::new("one-start-at-a-time").unwrap();
    let planted = isolated.root().join("planted");
    let hi: Vec<OsString> = vec!["hi".into()];
    let ways: Vec<(&str, Box<dyn FnOnce() + Send>)> = vec![
        ("a run", Box::new(|| drop(run(&named("/bin/echo", &["hi"])).unwrap()))),
        ("a run on the terminal", Box::new(|| assert!(run_on_terminal(&named("/usr/bin/true", &[])).is_ok()))),
        ("a streamed run", Box::new(|| assert!(streaming::start(&named("/bin/echo", &["hi"])).unwrap().finished()))),
        ("a run reading a secret", Box::new(|| drop(run_reading_secret(&named("/bin/cat", &[]), b"secret", &|path| vec![path.to_string()]).unwrap()))),
        ("an attached run", Box::new(|| assert!(attached::waited(Path::new("/usr/bin/true"), &[], &[]).is_ok()))),
        ("an attached run whose output is read", Box::new(move || drop(attached::output_read(Path::new("/bin/echo"), &hi).unwrap()))),
        ("a planted program", Box::new(move || plant_program(&planted, b"#!/bin/sh\n", 0o755).unwrap())),
    ];
    for (way, start) in ways {
        assert!(!finished_while_held(start), "{way} went on while another start held the lock");
    }
}
