//! Tests a run folder on Windows: locked for its run, kept while the run or a program it started has the lock open, and removed after.

#![cfg(windows)]

use std::process::{Command, Stdio};

use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::{RECORD, Scratch, disk_runs};
use saw_platform::sandbox::write::hold;

#[test]
fn a_run_locks_its_folder_and_removes_it_when_it_ends() {
    let sandbox = Isolated::new("windows-run-ends").unwrap();
    let temp = sandbox.folder("temp").unwrap();
    let run = Scratch::new(temp.clone(), sandbox.root().join("kept"));
    let root = run.root().unwrap();
    assert!(root.join(RECORD).exists() && root.join(disk_runs::LOCK_FILE).exists(), "{}", root.display());
    assert_eq!(run.release(), Vec::<String>::new());
    assert!(!root.exists(), "{}", root.display());
}

#[test]
fn a_run_folder_stays_while_its_run_or_a_program_it_started_has_it_open_and_the_next_run_removes_it() {
    let sandbox = Isolated::new("windows-gone-run").unwrap();
    let temp = sandbox.folder("temp").unwrap();
    let made = disk_runs::make_in_temporary_folder(&temp).expect("a run folder is made in an account's own temporary folder");
    let sweep = || disk_runs::clear_gone_runs(&hold(&temp).unwrap(), &temp);
    sweep();
    assert!(made.path.exists(), "the run still lives");
    let mut started = Command::new("ping").args(["-n", "60", "127.0.0.1"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    drop(made.lock);
    sweep();
    let kept_for_the_program = made.path.exists();
    started.kill().unwrap();
    started.wait().unwrap();
    assert!(kept_for_the_program, "a program the run started still has its lock file open");
    sweep();
    assert!(!made.path.exists(), "the next run removes a folder whose run and programs have ended");
}
