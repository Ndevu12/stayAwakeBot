//! Tests a run folder on Windows: locked for its run, kept while the run or a program it started has the lock open, and removed after.

#![cfg(windows)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use saw_platform::programs::Invocation;
use saw_platform::programs::streaming::{Streaming, start};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::{RECORD, Scratch, disk_runs};
use saw_platform::sandbox::write::{give_to, hold, owner_of};
use saw_platform::system_programs::{system_program, windows_system_root};
use saw_platform::windows_security::{administrator, current_sid};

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
    owned_by_the_account(&[&temp, &made.path]);
    let sweep = || disk_runs::clear_gone_runs(&hold(&temp).unwrap(), &temp);
    sweep();
    assert!(made.path.exists(), "the run still lives");
    let started = a_program_the_run_started();
    drop(made.lock);
    sweep();
    let kept_for_the_program = made.path.exists();
    drop(started);
    assert!(kept_for_the_program, "a program the run started still has its lock file open");
    sweep();
    assert!(!made.path.exists(), "the next run removes a folder whose run and programs have ended: {}", what_the_sweep_saw(&temp, &made.path));
}

/// Give folders to the account this run acts for.
fn owned_by_the_account(folders: &[&Path]) {
    let account = current_sid().expect("this run's account");
    for folder in folders {
        give_to(folder, &account).unwrap();
    }
}

/// Start a program that holds the run's open lock file until it is stopped.
fn a_program_the_run_started() -> Streaming {
    let root = windows_system_root();
    let invocation = Invocation {
        program: system_program(&[&format!("{root}\\System32\\PING.EXE")]).expect("ping"),
        args: ["-n", "60", "127.0.0.1"].map(String::from).to_vec(),
        env: BTreeMap::from([(OsString::from("SystemRoot"), OsString::from(&root))]),
        timeout: Duration::from_secs(90),
        ..Invocation::default()
    };
    start(&invocation).expect("ping starts")
}

/// Say who this run is, who owns each folder, and what the sweep reads of the disk.
fn what_the_sweep_saw(temp: &Path, run: &Path) -> String {
    let held = hold(temp).unwrap();
    let owners: Vec<String> = [temp, run].iter().map(|folder| format!("{} owned by {:?}", folder.display(), owner_of(folder).ok())).collect();
    format!(
        "account {:?}, administrator {}, {}; file system {:?}, local disk {:?}, locks seen {:?}",
        current_sid(),
        administrator(),
        owners.join(", "),
        held.file_system_name(),
        held.is_on_a_local_disk(),
        disk_runs::locks_are_seen(&held)
    )
}
