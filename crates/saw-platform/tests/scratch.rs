//! Tests for temporary work areas.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::*;

#[test]
fn a_folder_that_denies_removal_is_reopened_and_removed() {
    let sandbox = Isolated::new("denies").unwrap();
    let base = sandbox.folder("denies").unwrap();
    let inner = base.join("shut");
    fs::create_dir_all(inner.join("deeper")).unwrap();
    fs::write(inner.join("deeper/file"), b"x").unwrap();
    fs::set_permissions(&inner, fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(remove_tree(&base), "");
    assert!(!base.exists());
}

#[test]
fn a_teardown_runs_before_its_area_is_removed() {
    let sandbox = Isolated::new("teardown").unwrap();
    let run = sandbox.sandbox().scratch();
    let ran = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&ran);
    let area = run.new_dir("a holding copy", Some(Box::new(move |_| {
        seen.store(true, Ordering::SeqCst);
        String::new()
    }))).unwrap();
    assert!(run.release().is_empty());
    assert!(ran.load(Ordering::SeqCst));
    assert!(!area.exists());
}

#[test]
fn a_kept_folder_outlives_the_run_and_the_run_folder_does_not() {
    let sandbox = Isolated::new("kept").unwrap();
    let run = sandbox.sandbox().scratch();
    let kept = run.kept_dir("Reports for you").unwrap();
    let file = run.new_file("a key", ".pem", 0o600).unwrap();
    let root = run.root().unwrap();
    assert!(kept.starts_with(sandbox.sandbox().stores().kept_reports().join("reports-for-you")));
    assert_eq!(fs::metadata(kept.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(run.release_path(&file), "");
    assert!(!file.exists());
    assert!(run.release().is_empty());
    assert!(kept.is_dir());
    assert!(!root.exists());
}

/// Storage that keeps files in memory under one folder and on disk everywhere else.
struct MemoryUnder(std::path::PathBuf);

impl saw_platform::files::storage_reads::StorageReads for MemoryUnder {
    fn available_bytes(&self, _folder: &std::path::Path) -> Option<u64> {
        Some(1 << 40)
    }

    fn is_memory_backed(&self, folder: &std::path::Path) -> Option<bool> {
        Some(folder.starts_with(&self.0))
    }

    fn available_memory_bytes(&self) -> Option<u64> {
        Some(1 << 30)
    }
}

/// Make a run whose temporary folder is in a sandbox, with a disk folder and storage that keeps files in memory under one folder.
fn run_with_memory_under(sandbox: &Isolated, memory_under: &str, disk: &str) -> (Scratch, std::path::PathBuf, std::path::PathBuf) {
    let temp = sandbox.folder("temp").unwrap();
    let disk = sandbox.root().join(disk);
    let run = Scratch::new(temp.clone(), sandbox.root().join("kept"))
        .with_disk_folder(disk.clone())
        .reading_storage_with(Arc::new(MemoryUnder(sandbox.root().join(memory_under))));
    (run, temp, disk)
}

#[test]
fn a_large_folder_goes_to_disk_when_the_temporary_folder_is_memory_and_is_released() {
    let sandbox = Isolated::new("off-memory").unwrap();
    let (run, _temp, disk) = run_with_memory_under(&sandbox, "temp", "cache/saw/scratch");
    let made = run.new_dir_off_memory("a copy", &[&sandbox.root().join("repo")]).unwrap();
    assert_eq!(made.parent(), Some(disk.as_path()));
    assert!(made.file_name().unwrap().to_string_lossy().starts_with(ROOT_PREFIX));
    assert_eq!(run.release(), Vec::<String>::new());
    assert!(!made.exists());
    assert_eq!(fs::read_dir(&disk).unwrap().count(), 0);
}

#[test]
fn a_large_folder_stays_in_a_temporary_folder_on_disk() {
    let sandbox = Isolated::new("on-disk").unwrap();
    let (run, temp, disk) = run_with_memory_under(&sandbox, "elsewhere", "cache/saw/scratch");
    let made = run.new_dir_off_memory("a copy", &[]).unwrap();
    assert!(made.starts_with(&temp));
    assert!(!disk.exists());
    assert_eq!(run.release(), Vec::<String>::new());
}

#[test]
fn a_disk_folder_inside_an_avoided_folder_or_in_memory_is_not_used() {
    let sandbox = Isolated::new("avoided").unwrap();
    let (run, temp, disk) = run_with_memory_under(&sandbox, "temp", "repo/.cache/saw/scratch");
    let made = run.new_dir_off_memory("a copy", &[&sandbox.root().join("repo")]).unwrap();
    assert!(made.starts_with(&temp));
    assert!(!sandbox.root().join("repo").exists());
    let (in_memory, temp, _) = run_with_memory_under(&sandbox, "", "cache/saw/scratch");
    assert!(in_memory.new_dir_off_memory("a copy", &[]).unwrap().starts_with(&temp));
    assert_eq!(run.release(), Vec::<String>::new());
    assert_eq!(in_memory.release(), Vec::<String>::new());
    assert!(!disk.exists());
}

/// Make a run folder in a disk scratch folder holding a record.
fn run_folder(disk: &std::path::Path, name: &str, record: &str) -> std::path::PathBuf {
    let folder = disk.join(format!("{ROOT_PREFIX}{name}"));
    fs::create_dir_all(folder.join("objects.git")).unwrap();
    fs::write(folder.join(RECORD), record).unwrap();
    folder
}

/// Give a record naming a process, an account and a start time.
fn record(pid: u32, uid: u32, start_time: i64) -> String {
    format!("{{\"version\": 1, \"pid\": {pid}, \"uid\": {uid}, \"start_time\": {start_time}}}")
}

/// Give a pid no process holds now, the highest free one below the system's limit.
#[cfg(target_os = "linux")]
fn gone_pid() -> u32 {
    let most: u32 = fs::read_to_string("/proc/sys/kernel/pid_max").unwrap().trim().parse().unwrap();
    (2..most).rev().find(|pid| !std::path::Path::new(&format!("/proc/{pid}")).exists()).unwrap()
}

#[test]
fn only_the_folders_of_gone_runs_of_this_account_are_removed() {
    use saw_platform::sandbox::scratch::gone_runs::{RunProcess, remove_gone_runs};
    let sandbox = Isolated::new("gone-runs").unwrap();
    let disk = sandbox.folder("cache/saw/scratch").unwrap();
    let uid = saw_platform::account::user_id();
    let dead = run_folder(&disk, "dead", &record(100, uid, 5));
    let live = run_folder(&disk, "live", &record(200, uid, 7));
    let reused = run_folder(&disk, "reused", &record(300, uid, 7));
    let foreign = run_folder(&disk, "foreign", &record(100, uid + 1, 5));
    let corrupt = run_folder(&disk, "corrupt", "{\"pid\": 100, \"uid\": ");
    let unstarted = run_folder(&disk, "unstarted", &format!("{{\"pid\": 200, \"uid\": {uid}}}"));
    let unnamed = run_folder(&disk, "x", &record(100, uid, 5)).with_file_name("other-dead");
    fs::rename(disk.join(format!("{ROOT_PREFIX}x")), &unnamed).unwrap();
    let outside = run_folder(&sandbox.folder("outside").unwrap(), "target", &record(100, uid, 5));
    let link = disk.join(format!("{ROOT_PREFIX}link"));
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let processes = |pid: u32| match pid {
        100 => RunProcess::Gone,
        200 => RunProcess::StartedAt(7),
        300 => RunProcess::StartedAt(9),
        _ => RunProcess::Unknown,
    };
    let mut removed = remove_gone_runs(&disk, uid, &processes);
    removed.sort();
    assert_eq!(removed, vec![dead.clone(), reused.clone()]);
    assert!(!dead.exists() && !reused.exists());
    for kept in [&live, &foreign, &corrupt, &unstarted, &unnamed, &outside] {
        assert!(kept.join(RECORD).exists(), "{}", kept.display());
    }
    assert!(fs::symlink_metadata(&link).is_ok());
}

#[cfg(target_os = "linux")]
#[test]
fn the_system_tells_a_gone_process_from_a_running_one() {
    use saw_platform::sandbox::scratch::gone_runs::{RunProcess, system_run_process};
    assert!(matches!(system_run_process(saw_platform::programs::process_id()), RunProcess::StartedAt(_)));
    assert_eq!(system_run_process(gone_pid()), RunProcess::Gone);
}

#[cfg(target_os = "linux")]
#[test]
fn a_new_run_removes_a_gone_runs_disk_folder_and_records_its_own() {
    let sandbox = Isolated::new("sweeps-gone-runs").unwrap();
    let (run, _temp, disk) = run_with_memory_under(&sandbox, "temp", "cache/saw/scratch");
    let uid = saw_platform::account::user_id();
    let gone = run_folder(&disk, "a-copy-gone", &record(gone_pid(), uid, 1));
    let made = run.new_dir_off_memory("a copy", &[]).unwrap();
    assert!(!gone.exists());
    let written = fs::read_to_string(made.join(RECORD)).unwrap();
    assert!(written.contains(&format!("\"pid\": {}", saw_platform::programs::process_id())) && written.contains("\"start_time\""), "{written}");
    let (later, _, _) = run_with_memory_under(&sandbox, "temp", "cache/saw/scratch");
    later.new_dir_off_memory("a copy", &[]).unwrap();
    assert!(made.join(RECORD).exists());
    assert_eq!(later.release(), Vec::<String>::new());
    assert_eq!(run.release(), Vec::<String>::new());
}
