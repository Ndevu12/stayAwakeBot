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

/// Give a record naming a process, an account, a start time, a boot and a process id namespace.
fn record(pid: u32, uid: u32, start_time: i64, boot_id: &str, pid_namespace: u64) -> String {
    format!("{{\"version\": 1, \"pid\": {pid}, \"uid\": {uid}, \"start_time\": {start_time}, \"boot_id\": \"{boot_id}\", \"pid_namespace\": {pid_namespace}}}")
}

/// Give this account in boot "boot-a" and namespace 7.
fn this_run() -> saw_platform::sandbox::scratch::gone_runs::ThisRun {
    saw_platform::sandbox::scratch::gone_runs::ThisRun { uid: saw_platform::account::user_id(), boot_id: "boot-a".to_string(), pid_namespace: 7 }
}

/// Say process 100 is gone, 200 started at 7, 300 started at 9, and nothing of the rest.
fn processes(pid: u32) -> saw_platform::sandbox::scratch::gone_runs::RunProcess {
    use saw_platform::sandbox::scratch::gone_runs::RunProcess;
    match pid {
        100 => RunProcess::Gone,
        200 => RunProcess::StartedAt(7),
        300 => RunProcess::StartedAt(9),
        _ => RunProcess::Unknown,
    }
}

/// Give the names of the run folders a sweep of a folder removes, sorted.
fn swept(disk: &std::path::Path, this_run: &saw_platform::sandbox::scratch::gone_runs::ThisRun) -> Vec<String> {
    let mut removed: Vec<String> = saw_platform::sandbox::scratch::gone_runs::remove_gone_runs(disk, this_run, &processes)
        .into_iter()
        .map(|name| name.to_string_lossy().trim_start_matches(ROOT_PREFIX).to_string())
        .collect();
    removed.sort();
    removed
}

/// Give a pid no process holds now, the highest free one below the system's limit.
#[cfg(target_os = "linux")]
fn gone_pid() -> u32 {
    let most: u32 = fs::read_to_string("/proc/sys/kernel/pid_max").unwrap().trim().parse().unwrap();
    (2..most).rev().find(|pid| !std::path::Path::new(&format!("/proc/{pid}")).exists()).unwrap()
}

#[test]
fn only_the_folders_of_gone_runs_of_this_account_and_namespace_are_removed() {
    let sandbox = Isolated::new("gone-runs").unwrap();
    let disk = sandbox.folder("cache/saw/scratch").unwrap();
    let uid = saw_platform::account::user_id();
    run_folder(&disk, "dead", &record(100, uid, 5, "boot-a", 7));
    run_folder(&disk, "reused", &record(300, uid, 7, "boot-a", 7));
    run_folder(&disk, "earlier-boot", &record(200, uid, 7, "boot-old", 7));
    let mut kept = vec![
        run_folder(&disk, "live", &record(200, uid, 7, "boot-a", 7)),
        run_folder(&disk, "other-namespace", &record(100, uid, 5, "boot-a", 8)),
        run_folder(&disk, "foreign", &record(100, uid + 1, 5, "boot-a", 7)),
        run_folder(&disk, "corrupt", "{\"pid\": 100, \"uid\": "),
        run_folder(&disk, "unstarted", &format!("{{\"pid\": 200, \"uid\": {uid}, \"boot_id\": \"boot-a\", \"pid_namespace\": 7}}")),
        run_folder(&disk, "unbooted", &format!("{{\"pid\": 100, \"uid\": {uid}, \"start_time\": 5, \"pid_namespace\": 7}}")),
        run_folder(&disk, "shared", &record(100, uid, 5, "boot-a", 7)),
    ];
    fs::set_permissions(&kept[6], fs::Permissions::from_mode(0o770)).unwrap();
    let unnamed = disk.join("other-dead");
    fs::rename(run_folder(&disk, "x", &record(100, uid, 5, "boot-a", 7)), &unnamed).unwrap();
    kept.push(unnamed);
    let outside = run_folder(&sandbox.folder("outside").unwrap(), "target", &record(100, uid, 5, "boot-a", 7));
    std::os::unix::fs::symlink(&outside, disk.join(format!("{ROOT_PREFIX}link"))).unwrap();
    kept.push(outside);
    assert_eq!(swept(&disk, &this_run()), vec!["dead", "earlier-boot", "reused"]);
    for folder in &kept {
        assert!(folder.join(RECORD).exists(), "{}", folder.display());
    }
    assert!(fs::symlink_metadata(disk.join(format!("{ROOT_PREFIX}link"))).is_ok());
}

#[test]
fn a_gone_runs_folder_is_removed_without_touching_what_a_link_in_it_names() {
    let sandbox = Isolated::new("gone-run-link").unwrap();
    let disk = sandbox.folder("cache/saw/scratch").unwrap();
    let victim = sandbox.folder("victim").unwrap();
    fs::write(victim.join("kept.txt"), b"mine").unwrap();
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o750)).unwrap();
    let dead = run_folder(&disk, "dead", &record(100, saw_platform::account::user_id(), 5, "boot-a", 7));
    let shut = dead.join("objects.git").join("shut");
    fs::create_dir_all(&shut).unwrap();
    std::os::unix::fs::symlink(&victim, shut.join("victim")).unwrap();
    fs::set_permissions(&shut, fs::Permissions::from_mode(0o555)).unwrap();
    assert_eq!(swept(&disk, &this_run()), vec!["dead"]);
    assert!(!dead.exists());
    assert_eq!(fs::metadata(&victim).unwrap().permissions().mode() & 0o7777, 0o750);
    assert_eq!(fs::read(victim.join("kept.txt")).unwrap(), b"mine");
}

#[test]
fn a_scratch_folder_another_account_may_write_or_owns_is_not_swept() {
    let sandbox = Isolated::new("gone-runs-shared").unwrap();
    let disk = sandbox.folder("cache/saw/scratch").unwrap();
    let uid = saw_platform::account::user_id();
    let dead = run_folder(&disk, "dead", &record(100, uid, 5, "boot-a", 7));
    fs::set_permissions(&disk, fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(swept(&disk, &this_run()), Vec::<String>::new());
    fs::set_permissions(&disk, fs::Permissions::from_mode(0o700)).unwrap();
    let foreign = run_folder(&disk, "foreign", &record(100, uid + 1, 5, "boot-a", 7));
    let elsewhere = saw_platform::sandbox::scratch::gone_runs::ThisRun { uid: uid + 1, ..this_run() };
    assert_eq!(swept(&disk, &elsewhere), Vec::<String>::new());
    assert!(dead.exists() && foreign.exists());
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
    use saw_platform::sandbox::scratch::gone_runs::ThisRun;
    let sandbox = Isolated::new("sweeps-gone-runs").unwrap();
    let (run, _temp, disk) = run_with_memory_under(&sandbox, "temp", "cache/saw/scratch");
    let this_run = ThisRun::of_system().unwrap();
    let gone = run_folder(&disk, "a-copy-gone", &record(gone_pid(), this_run.uid, 1, &this_run.boot_id, this_run.pid_namespace));
    let made = run.new_dir_off_memory("a copy", &[]).unwrap();
    assert!(!gone.exists());
    let written = fs::read_to_string(made.join(RECORD)).unwrap();
    for field in [format!("\"pid\": {}", saw_platform::programs::process_id()), "\"start_time\"".to_string(), "\"boot_id\"".to_string(), "\"pid_namespace\"".to_string()] {
        assert!(written.contains(&field), "{written}");
    }
    let (later, _, _) = run_with_memory_under(&sandbox, "temp", "cache/saw/scratch");
    later.new_dir_off_memory("a copy", &[]).unwrap();
    assert!(made.join(RECORD).exists());
    assert_eq!(later.release(), Vec::<String>::new());
    assert_eq!(run.release(), Vec::<String>::new());
}
