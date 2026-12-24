//! Tests a run folder removed only in part, in a process of its own: a program started beside it holds the run's lock too.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_platform::files::storage_reads::StorageReads;
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::{RECORD, Scratch, disk_runs};
use saw_platform::sandbox::write::hold;

/// Storage that keeps a folder named `temp` in memory.
struct TempInMemory;

impl StorageReads for TempInMemory {
    fn available_bytes(&self, _folder: &Path) -> Option<u64> {
        Some(u64::MAX)
    }

    fn is_memory_backed(&self, folder: &Path) -> Option<bool> {
        Some(folder.components().any(|part| part.as_os_str() == "temp"))
    }

    fn available_memory_bytes(&self) -> Option<u64> {
        Some(u64::MAX)
    }
}

/// Make folders in a folder down to a path longer than the system takes.
fn too_deep_to_name(folder: &Path) {
    let name = "too-long-a-path-to-name".repeat(9);
    let mut deepest = hold(folder).unwrap();
    for _ in 0..30 {
        deepest.make_dir(name.as_ref(), 0o700).unwrap();
        deepest = deepest.hold_child(name.as_ref()).unwrap();
    }
}

/// Start a run whose temporary and disk folders lie in a folder, each run folder holding folders too deep to name.
fn deep_run(room: &Path) -> (Scratch, [(PathBuf, PathBuf); 2]) {
    let (temp, disk) = (room.join("temp"), room.join("disk"));
    for folder in [&temp, &disk] {
        fs::create_dir(folder).unwrap();
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let run = Scratch::new(temp.clone(), room.join("kept")).with_disk_folder(disk.clone()).reading_storage_with(Arc::new(TempInMemory));
    let made = [(run.root().unwrap(), temp), (run.new_dir_off_memory("a copy", &[]).unwrap(), disk)];
    made.iter().for_each(|(folder, _)| too_deep_to_name(folder));
    (run, made)
}

#[test]
fn a_run_folder_too_deep_to_name_is_removed_by_its_own_run() {
    let sandbox = Isolated::new("removed-whole").unwrap();
    let (run, made) = deep_run(&sandbox.folder("room").unwrap());
    assert_eq!(run.release(), Vec::<String>::new());
    assert!(made.iter().all(|(folder, _)| !folder.exists()));
}

#[test]
fn it_keeps_its_record_and_goes_once_its_run_has_ended() {
    let sandbox = Isolated::new("removed-in-part").unwrap();
    let room = sandbox.folder("room").unwrap();
    let shared = sandbox.folder("shared").unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
    let through_a_link = shared.join("a-link-anyone-could-place");
    std::os::unix::fs::symlink(&room, &through_a_link).unwrap();
    let (run, [(left, holder), (copy, _)]) = deep_run(&through_a_link);
    assert_eq!(run.release().len(), 1);
    drop(run);
    assert!(!copy.exists());
    assert!(left.starts_with(&holder) && left.join(RECORD).exists() && left.join(disk_runs::LOCK_FILE).exists());
    disk_runs::clear_gone_runs(&hold(&holder).unwrap(), &holder);
    let locks_are_seen = disk_runs::locks_are_seen(&hold(&holder).unwrap()) == Some(true);
    assert_eq!(left.exists(), !locks_are_seen);
}
