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
