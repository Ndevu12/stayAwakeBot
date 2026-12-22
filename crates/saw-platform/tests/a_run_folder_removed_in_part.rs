//! Tests a run folder removed only in part, in a process of its own: a program started beside it holds the run's lock too.

#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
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

#[test]
fn it_keeps_its_record_and_goes_once_its_run_has_ended() {
    let sandbox = Isolated::new("removed-in-part").unwrap();
    let room = sandbox.folder("room").unwrap();
    let (temp, disk) = (room.join("temp"), room.join("disk"));
    for folder in [&temp, &disk] {
        fs::create_dir(folder).unwrap();
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let run = Scratch::new(temp.clone(), room.join("kept")).with_disk_folder(disk.clone()).reading_storage_with(Arc::new(TempInMemory));
    let made = [(run.root().unwrap(), &temp), (run.new_dir_off_memory("a copy", &[]).unwrap(), &disk)];
    made.iter().for_each(|(folder, _)| too_deep_to_name(folder));
    assert_eq!(run.release().len(), 2);
    drop(run);
    for (folder, holder) in made {
        assert!(folder.starts_with(holder) && folder.join(RECORD).exists() && folder.join(disk_runs::LOCK_FILE).exists());
        disk_runs::clear_gone_runs(&hold(holder).unwrap(), holder);
        let locks_are_seen = hold(holder).unwrap().file_system_type().is_some_and(|kind| disk_runs::FILE_SYSTEMS_WITH_SEEN_LOCKS.contains(&kind));
        assert_eq!(folder.exists(), !locks_are_seen);
    }
}
