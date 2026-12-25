//! A program a test plants starts at once, while other threads plant and start their own.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::thread;

use saw_platform::sandbox::Isolated;

#[test]
fn a_planted_program_holds_its_bytes_and_mode() {
    let sandbox = Isolated::new("planted-program").unwrap();
    let program = sandbox.program("bin/tool", b"#!/bin/sh\necho planted\n", 0o750).unwrap();
    assert_eq!(std::fs::read(&program).unwrap(), b"#!/bin/sh\necho planted\n");
    assert_eq!(std::fs::metadata(&program).unwrap().permissions().mode() & 0o777, 0o750);
    assert_eq!(Command::new(&program).output().unwrap().stdout, b"planted\n");
}

#[test]
fn programs_planted_and_started_side_by_side_all_start() {
    let sandbox = Isolated::new("planted-programs").unwrap();
    let root = sandbox.root().to_path_buf();
    let workers: Vec<_> = (0..4)
        .map(|worker| {
            let root = root.clone();
            thread::spawn(move || {
                for round in 0..8 {
                    let program = root.join(format!("tool-{worker}-{round}"));
                    saw_platform::sandbox::plant_program(&program, format!("#!/bin/sh\nexit {}\n", round % 3), 0o755).unwrap();
                    let status = Command::new(&program).status().unwrap();
                    assert_eq!(status.code(), Some(round % 3), "{}", program.display());
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
}
