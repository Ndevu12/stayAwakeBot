//! Tests a run folder on Windows: locked for its run, kept while the run or a program it started has the lock open, and removed after.

#![cfg(windows)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use saw_platform::programs::{Invocation, Runner, SystemRunner};
use saw_platform::programs::streaming::{Streaming, start};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::{RECORD, Scratch, disk_runs};
use saw_platform::sandbox::write::{give_to, hold, owner_of};
use saw_platform::system_programs::{system_program, windows_system_root};
use saw_platform::windows_security::{ADMINISTRATORS, administrator, current_sid, elevated_administrator};

const USERS: &str = "S-1-5-32-545";

/// Held by each test: a program one test starts would keep open the locks of runs that other tests make.
static ONE_TEST_AT_A_TIME: Mutex<()> = Mutex::new(());

fn alone() -> MutexGuard<'static, ()> {
    ONE_TEST_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner)
}

#[test]
fn a_run_locks_its_folder_and_removes_it_when_it_ends() {
    let _alone = alone();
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
    let _alone = alone();
    let sandbox = Isolated::new("windows-gone-run").unwrap();
    let temp = sandbox.folder("temp").unwrap();
    let made = disk_runs::make_in_temporary_folder(&temp).expect("a run folder is made in an account's own temporary folder");
    owned_by_the_account(&[&temp, &made.path]);
    sweep(&temp);
    assert!(made.path.exists(), "the run still lives");
    let started = a_program_the_run_started();
    drop(made.lock);
    sweep(&temp);
    let kept_for_the_program = made.path.exists();
    drop(started);
    assert!(kept_for_the_program, "a program the run started still has its lock file open");
    sweep(&temp);
    assert!(!made.path.exists(), "the next run removes a folder whose run and programs have ended: {}", what_the_sweep_saw(&temp, &made.path));
}

#[test]
fn the_next_run_removes_a_gone_runs_folder_with_the_owner_windows_gave_it() {
    let _alone = alone();
    let sandbox = Isolated::new("windows-given-owner").unwrap();
    let (temp, gone) = a_gone_run_with_the_owner_windows_gave_it(&sandbox);
    sweep(&temp);
    assert!(!gone.exists(), "the next run removes a folder whose run has ended: {}", what_the_sweep_saw(&temp, &gone));
}

#[test]
fn a_gone_runs_folder_stays_while_other_accounts_may_write_in_it_or_in_the_folder_it_is_in() {
    let _alone = alone();
    let sandbox = Isolated::new("windows-others-may-write").unwrap();
    let (temp, gone) = a_gone_run_with_the_owner_windows_gave_it(&sandbox);
    for opened in [&temp, &gone] {
        change_access(opened, &["/grant", &format!("*{USERS}:M")]);
        sweep(&temp);
        assert!(gone.exists(), "other accounts may write in {}", opened.display());
        change_access(opened, &["/remove:g", &format!("*{USERS}")]);
    }
    sweep(&temp);
    assert!(!gone.exists(), "no other account may write there any more: {}", what_the_sweep_saw(&temp, &gone));
}

#[test]
fn a_gone_runs_folder_stays_while_its_record_names_another_account() {
    let _alone = alone();
    let sandbox = Isolated::new("windows-another-accounts-record").unwrap();
    let (temp, gone) = a_gone_run_with_the_owner_windows_gave_it(&sandbox);
    let account = current_sid().expect("this run's account");
    let record = fs::read_to_string(gone.join(RECORD)).unwrap();
    assert!(record.contains(&account), "{record}");
    fs::write(gone.join(RECORD), record.replace(&account, "S-1-5-21-1-2-3-1001")).unwrap();
    sweep(&temp);
    assert!(gone.exists(), "the record names another account");
    fs::write(gone.join(RECORD), record).unwrap();
    sweep(&temp);
    assert!(!gone.exists(), "the record names this account again: {}", what_the_sweep_saw(&temp, &gone));
}

/// Make the folder of a run that has ended: the Administrators group owns it and the folder it is in when this process is elevated.
fn a_gone_run_with_the_owner_windows_gave_it(sandbox: &Isolated) -> (PathBuf, PathBuf) {
    let temp = sandbox.folder("temp").unwrap();
    let made = disk_runs::make_in_temporary_folder(&temp).expect("a run folder is made in an account's own temporary folder");
    let owner = if elevated_administrator() { ADMINISTRATORS.to_string() } else { current_sid().expect("this run's account") };
    for folder in [&temp, &made.path] {
        assert_eq!(owner_of(folder).unwrap(), owner, "{}", folder.display());
    }
    (temp, made.path)
}

/// Remove the folders of gone runs from a temporary folder.
fn sweep(temp: &Path) {
    disk_runs::clear_gone_runs(&hold(temp).unwrap(), temp);
}

/// Change a folder's permissions list through the system's access-control program.
fn change_access(folder: &Path, change: &[&str]) {
    let program = system_program(&[&format!("{}\\System32\\icacls.exe", windows_system_root())]).expect("icacls");
    let command: Vec<String> = [program.display().to_string(), folder.display().to_string().trim_start_matches(r"\\?\").to_string()].into_iter().chain(change.iter().map(|word| word.to_string())).collect();
    let done = SystemRunner { timeout: Duration::from_secs(20) }.run(&command, None).expect("icacls runs");
    assert_eq!(done, Some(0), "{command:?}");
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
        "account {:?}, administrator {}, elevated {}, {}; file system {:?}, local disk {:?}, locks seen {:?}",
        current_sid(),
        administrator(),
        elevated_administrator(),
        owners.join(", "),
        held.file_system_name(),
        held.is_on_a_local_disk(),
        disk_runs::locks_are_seen(&held)
    )
}
