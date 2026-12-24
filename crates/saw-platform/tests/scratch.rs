//! Tests for temporary work areas.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::*;
use saw_platform::sandbox::scratch::disk_runs;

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

fn mode_of(path: &std::path::Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn a_tree_deeper_than_a_whole_path_can_name_is_removed() {
    let sandbox = Isolated::new("deep").unwrap();
    let base = sandbox.folder("deep").unwrap();
    let part = "d".repeat(200);
    let steps = format!("cd \"$1\" && for step in $(seq 25); do mkdir {part} && cd {part} || exit 1; done && echo x > x.js");
    assert!(std::process::Command::new("/bin/sh").args(["-c", &steps, "sh"]).arg(&base).status().unwrap().success());
    assert_eq!(remove_tree(&base.join(&part)), "");
    assert!(!base.join(&part).exists());
}

#[test]
fn an_area_whose_removal_fails_is_held_for_the_runs_own_release() {
    let sandbox = Isolated::new("held-on-failure").unwrap();
    let run = sandbox.sandbox().scratch();
    let area = run.new_dir("the files of a commit", None).unwrap();
    let above = area.parent().unwrap().to_path_buf();
    fs::set_permissions(&above, fs::Permissions::from_mode(0o555)).unwrap();
    let why = run.release_path(&area);
    fs::set_permissions(&above, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!why.is_empty() && area.exists());
    assert!(run.held().iter().any(|(path, _)| *path == area));
    assert!(run.release().is_empty());
    assert!(!area.exists());
}

#[test]
fn a_removal_that_fails_leaves_the_folder_above_as_it_was() {
    let sandbox = Isolated::new("folder-above").unwrap();
    let above = sandbox.folder("temporary").unwrap();
    fs::create_dir_all(above.join("run/inner")).unwrap();
    fs::set_permissions(&above, fs::Permissions::from_mode(0o1555)).unwrap();
    let _ = remove_tree(&above.join("run"));
    assert_eq!(mode_of(&above), 0o1555);
    fs::set_permissions(&above, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn a_removal_leaves_what_a_link_in_a_closed_folder_leads_to_as_it_was() {
    let sandbox = Isolated::new("link-in-closed").unwrap();
    let (kept, kept_folder) = (sandbox.file("kept/file", b"x").unwrap(), sandbox.folder("kept/folder").unwrap());
    fs::set_permissions(&kept, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(&kept_folder, fs::Permissions::from_mode(0o755)).unwrap();
    let shut = sandbox.folder("run/shut").unwrap();
    std::os::unix::fs::symlink(&kept, shut.join("to-a-file")).unwrap();
    std::os::unix::fs::symlink(&kept_folder, shut.join("to-a-folder")).unwrap();
    fs::set_permissions(&shut, fs::Permissions::from_mode(0o500)).unwrap();
    let run = shut.parent().unwrap().to_path_buf();
    assert_eq!(remove_tree(&run), "");
    assert!(!run.exists());
    assert_eq!((mode_of(&kept), mode_of(&kept_folder)), (0o644, 0o755));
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

/// Letters a run folder's name ends in.
const MADE_UP: &str = "-abcd_123";

/// Make a run folder in a disk scratch folder holding a record and, when asked, a lock file.
fn run_folder(disk: &std::path::Path, name: &str, record: &str, with_lock: bool) -> std::path::PathBuf {
    let folder = disk.join(format!("{ROOT_PREFIX}{name}{MADE_UP}"));
    fs::create_dir_all(folder.join("objects.git")).unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(folder.join(RECORD), record).unwrap();
    if with_lock {
        fs::write(folder.join(disk_runs::LOCK_FILE), b"").unwrap();
    }
    folder
}

/// Give a record naming a process, an account and a machine.
fn record(pid: u32, uid: u32, machine: &str) -> String {
    format!("{{\"version\": 2, \"pid\": {pid}, \"uid\": {uid}, \"machine_id\": \"{machine}\"}}")
}

const EXT4: u32 = 0xEF53;

/// Give the names of the run folders a sweep by an account on machine "machine-a" removes, on a file system and with mount points, sorted.
fn swept_on(disk: &std::path::Path, uid: u32, file_system_type: u32, mounts: &[std::path::PathBuf]) -> Vec<String> {
    let held = saw_platform::sandbox::write::hold(disk).unwrap();
    let sweep = disk_runs::GoneRunSweep { account: uid, machine: "machine-a".to_string(), locks_are_seen: disk_runs::FILE_SYSTEMS_WITH_SEEN_LOCKS.contains(&file_system_type), mounts: mounts.iter().cloned().collect() };
    let mut removed: Vec<String> = sweep.remove_gone_runs(&held, disk).into_iter().map(|name| name.to_string_lossy().trim_start_matches(ROOT_PREFIX).trim_end_matches(MADE_UP).to_string()).collect();
    removed.sort();
    removed
}

/// Give the names of the run folders a sweep by an account on machine "machine-a" on ext4 removes, sorted.
fn swept(disk: &std::path::Path, uid: u32) -> Vec<String> {
    swept_on(disk, uid, EXT4, &[])
}

/// Start a program that holds a run folder's lock until it is killed, and wait until it holds it.
fn lock_holder(run: &std::path::Path) -> saw_platform::programs::streaming::Streaming {
    let lock = run.join(disk_runs::LOCK_FILE);
    let invocation = saw_platform::programs::Invocation {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), format!("exec perl -MFcntl=:flock -e 'open my $lock, \"<\", shift or die; flock $lock, LOCK_EX or die; sleep 30' '{}'", lock.display())],
        env: std::collections::BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]),
        timeout: std::time::Duration::from_secs(60),
        ..saw_platform::programs::Invocation::default()
    };
    let holder = saw_platform::programs::streaming::start(&invocation).unwrap();
    let probe = fs::File::open(&lock).unwrap();
    for _ in 0..500 {
        if matches!(probe.try_lock(), Err(fs::TryLockError::WouldBlock)) {
            return holder;
        }
        let _ = probe.unlock();
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("the lock was never taken");
}

#[test]
fn a_run_folder_is_removed_only_when_no_run_holds_its_lock_and_this_machine_made_it() {
    let sandbox = Isolated::new("gone-runs").unwrap();
    let disk = sandbox.folder("cache/saw/scratch").unwrap();
    let uid = saw_platform::account::user_id();
    run_folder(&disk, "dead", &record(100, uid, "machine-a"), true);
    let live_elsewhere = run_folder(&disk, "live-in-another-namespace", &record(1, uid, "machine-a"), true);
    let holder = lock_holder(&live_elsewhere);
    let kept = [
        live_elsewhere.clone(),
        run_folder(&disk, "another-machine", &record(100, uid, "machine-b"), true),
        run_folder(&disk, "no-lock", &record(100, uid, "machine-a"), false),
        run_folder(&disk, "foreign", &record(100, uid + 1, "machine-a"), true),
        run_folder(&disk, "corrupt", "{\"uid\": ", true),
        run_folder(&disk, "shared", &record(100, uid, "machine-a"), true),
        run_folder(&disk, "copied", &record(100, uid, "machine-a"), true),
        run_folder(&disk, "with-a-written-lock", &record(100, uid, "machine-a"), true),
    ];
    fs::set_permissions(&kept[5], fs::Permissions::from_mode(0o770)).unwrap();
    fs::set_permissions(&kept[6], fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(kept[7].join(disk_runs::LOCK_FILE), b"mine").unwrap();
    let renamed = disk.join(format!("{ROOT_PREFIX}kept-to-look-at"));
    fs::rename(run_folder(&disk, "renamed", &record(100, uid, "machine-a"), true), &renamed).unwrap();
    let outside = run_folder(&sandbox.folder("outside").unwrap(), "target", &record(100, uid, "machine-a"), true);
    std::os::unix::fs::symlink(&outside, disk.join(format!("{ROOT_PREFIX}link"))).unwrap();
    assert_eq!(swept(&disk, uid), vec!["dead"]);
    for folder in kept.iter().chain([&outside, &renamed]) {
        assert!(folder.join(RECORD).exists(), "{}", folder.display());
    }
    drop(holder);
    assert_eq!(swept(&disk, uid), vec!["live-in-another-namespace"]);
}

#[test]
fn a_start_opens_a_few_of_many_run_folders_and_later_starts_reach_the_rest() {
    let sandbox = Isolated::new("many-gone-runs").unwrap();
    let disk = sandbox.folder("cache/saw/scratch").unwrap();
    let uid = saw_platform::account::user_id();
    for count in 0..disk_runs::MOST_OPENED + 10 {
        run_folder(&disk, &format!("old-{count}"), &record(100, uid, "machine-a"), false);
    }
    run_folder(&disk, "dead", &record(100, uid, "machine-a"), true);
    let starts = (1..500).find(|_| swept(&disk, uid) == ["dead"]);
    assert!(starts.is_some() && fs::read_dir(&disk).unwrap().count() == disk_runs::MOST_OPENED + 10);
    for count in 0..disk_runs::MOST_OPENED + 10 {
        run_folder(&disk, &format!("ended-{count}"), &record(100, uid, "machine-a"), true);
    }
    assert!((1..=disk_runs::MOST_OPENED).contains(&swept(&disk, uid).len()));
}

#[test]
fn a_gone_runs_folder_is_removed_without_touching_what_a_link_in_it_names() {
    let sandbox = Isolated::new("gone-run-link").unwrap();
    let disk = sandbox.folder("cache/saw/scratch").unwrap();
    let victim = sandbox.folder("victim").unwrap();
    fs::write(victim.join("kept.txt"), b"mine").unwrap();
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o750)).unwrap();
    let uid = saw_platform::account::user_id();
    let dead = run_folder(&disk, "dead", &record(100, uid, "machine-a"), true);
    let shut = dead.join("objects.git").join("shut");
    fs::create_dir_all(&shut).unwrap();
    std::os::unix::fs::symlink(&victim, shut.join("victim")).unwrap();
    fs::set_permissions(&shut, fs::Permissions::from_mode(0o555)).unwrap();
    assert_eq!(swept(&disk, uid), vec!["dead"]);
    assert!(!dead.exists());
    assert_eq!(fs::metadata(&victim).unwrap().permissions().mode() & 0o7777, 0o750);
    assert_eq!(fs::read(victim.join("kept.txt")).unwrap(), b"mine");
}

#[test]
fn a_scratch_folder_another_account_may_write_or_owns_is_not_swept() {
    let sandbox = Isolated::new("gone-runs-shared").unwrap();
    let disk = sandbox.folder("cache/saw/scratch").unwrap();
    let uid = saw_platform::account::user_id();
    let dead = run_folder(&disk, "dead", &record(100, uid, "machine-a"), true);
    fs::set_permissions(&disk, fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(swept(&disk, uid), Vec::<String>::new());
    fs::set_permissions(&disk, fs::Permissions::from_mode(0o700)).unwrap();
    let foreign = run_folder(&disk, "foreign", &record(100, uid + 1, "machine-a"), true);
    assert_eq!(swept(&disk, uid + 1), Vec::<String>::new());
    assert!(dead.exists() && foreign.exists());
}

#[test]
fn a_folder_everyone_may_write_is_swept_only_when_it_keeps_entries_to_their_owners() {
    let sandbox = Isolated::new("gone-runs-sticky").unwrap();
    let temp = sandbox.folder("temp").unwrap();
    let uid = saw_platform::account::user_id();
    let dead = run_folder(&temp, "dead", &record(100, uid, "machine-a"), true);
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(swept(&temp, uid), Vec::<String>::new());
    assert!(dead.exists());
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o1777)).unwrap();
    assert_eq!(swept(&temp, uid), vec!["dead"]);
}

#[test]
fn a_run_locks_its_folder_and_leaves_another_running_ones_alone() {
    let sandbox = Isolated::new("two-runs").unwrap();
    let temp = sandbox.folder("temp").unwrap();
    let new_run = || Scratch::new(temp.clone(), sandbox.root().join("kept"));
    let (first, second) = (new_run(), new_run());
    let (one, two) = (first.root().unwrap(), second.root().unwrap());
    for made in [&one, &two] {
        let probe = fs::File::open(made.join(disk_runs::LOCK_FILE)).unwrap();
        assert!(made.starts_with(&temp) && matches!(probe.try_lock(), Err(fs::TryLockError::WouldBlock)));
    }
    assert_eq!((first.release(), second.release()), (Vec::new(), Vec::new()));
    assert_eq!(fs::read_dir(&temp).unwrap().count(), 0);
}

#[test]
fn a_disk_folder_on_a_file_system_that_may_hide_locks_is_not_swept() {
    let sandbox = Isolated::new("gone-runs-remote").unwrap();
    let disk = sandbox.folder("cache/saw/scratch").unwrap();
    let uid = saw_platform::account::user_id();
    let dead = run_folder(&disk, "dead", &record(100, uid, "machine-a"), true);
    for (overlay_or_nfs, name) in [(0x794C_7630, "overlay"), (0x6969, "nfs")] {
        assert_eq!(swept_on(&disk, uid, overlay_or_nfs, &[]), Vec::<String>::new(), "{name}");
    }
    assert!(dead.exists());
    assert_eq!(swept_on(&disk, uid, EXT4, &[]), vec!["dead"]);
}

#[test]
fn a_gone_runs_folder_holding_a_mount_point_is_kept() {
    let sandbox = Isolated::new("gone-runs-mount").unwrap();
    let disk = sandbox.folder("cache/saw/scratch").unwrap();
    let uid = saw_platform::account::user_id();
    let dead = run_folder(&disk, "dead", &record(100, uid, "machine-a"), true);
    fs::create_dir(dead.join("another area")).unwrap();
    assert_eq!(swept_on(&disk, uid, EXT4, &[dead.join("objects.git")]), Vec::<String>::new());
    assert!(dead.join("objects.git").exists() && !dead.join("another area").exists());
    assert_eq!(swept(&disk, uid), vec!["dead"], "a folder removed in part is removed whole by a later run");
}

#[test]
fn what_an_interrupted_removal_leaves_of_a_run_folder_is_removed_once_it_is_old() {
    let sandbox = Isolated::new("gone-runs-remnants").unwrap();
    let disk = sandbox.folder("cache/saw/scratch").unwrap();
    let uid = saw_platform::account::user_id();
    let here = record(100, uid, "machine-a");
    let elsewhere = record(100, uid, "machine-b");
    let written = format!("{{\n  \"version\": 2,\n  \"pid\": 4321,\n  \"uid\": {uid},\n  \"machine_id\": \"machine-a\"\n}}\n");
    let names: [(&str, &[(&str, &str)]); 14] = [
        ("aaa_only_lock", &[(disk_runs::LOCK_FILE, "")]),
        ("a-copy-record_1", &[(RECORD, &here)]),
        ("empty_01", &[]),
        ("unmarked", &[(disk_runs::LOCK_FILE, ""), (RECORD, "")]),
        ("unwritte", &[(disk_runs::LOCK_FILE, ""), (RECORD, &written[..written.len() / 2])]),
        ("unwritt2", &[(disk_runs::LOCK_FILE, ""), (RECORD, &written[..written.find("21,").unwrap()])]),
        ("comments", &[(RECORD, "{ // my own settings\n}")]),
        ("mark_bom", &[(RECORD, "\u{feff}{}")]),
        ("commands", &[(RECORD, "run the tests\n")]),
        ("pipeline", &[(disk_runs::LOCK_FILE, "mine")]),
        ("another_", &[(RECORD, &elsewhere)]),
        ("mains_01", &[(RECORD, r#"{"version": 1, "pid": 1, "uid": 1, "tmp_root": "/elsewhere"}"#)]),
        ("holds_01", &[("notes.txt", "x")]),
        ("my-own-notes", &[]),
    ];
    let folders: Vec<_> = names.iter().map(|(name, _)| disk.join(format!("{ROOT_PREFIX}{name}"))).collect();
    for (folder, (_, files)) in folders.iter().zip(names) {
        fs::create_dir(folder).unwrap();
        files.iter().for_each(|(name, text)| fs::write(folder.join(name), text).unwrap());
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert_eq!(swept(&disk, uid), Vec::<String>::new(), "a new one may belong to a run that has just begun");
    for folder in &folders {
        fs::File::open(folder).unwrap().set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 60 * 60)).unwrap();
    }
    let opened = disk.join(format!("{ROOT_PREFIX}empty_01"));
    fs::set_permissions(&opened, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(swept(&disk, uid), vec!["a-copy-record_1", "unmarked", "unwritt2", "unwritte"]);
    fs::set_permissions(&opened, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(swept(&disk, uid), vec!["empty_01"]);
}

#[test]
fn a_work_folder_closed_to_writing_is_removed() {
    let sandbox = Isolated::new("closed-area").unwrap();
    let run = Scratch::new(sandbox.folder("temp").unwrap(), sandbox.root().join("kept"));
    let area = run.new_dir("closed", None).unwrap();
    fs::write(area.join("file"), b"x").unwrap();
    fs::set_permissions(&area, fs::Permissions::from_mode(0o500)).unwrap();
    assert_eq!((run.release_path(&area), area.exists()), (String::new(), false));
}

#[test]
fn a_killed_run_is_removed_by_the_next_run_and_a_new_run_locks_its_own() {
    let sandbox = Isolated::new("killed-runs").unwrap();
    let room = sandbox.folder("room").unwrap();
    let (temp, disk) = (room.join("temp"), room.join("disk"));
    fs::create_dir_all(&temp).unwrap();
    fs::create_dir_all(&disk).unwrap();
    fs::set_permissions(&disk, fs::Permissions::from_mode(0o700)).unwrap();
    let new_run = || Scratch::new(temp.clone(), room.join("kept")).with_disk_folder(disk.clone()).reading_storage_with(Arc::new(MemoryUnder(temp.clone())));
    let machine = disk_runs::machine_id().expect("this machine has an identity");
    let killed = run_folder(&disk, "a-copy-killed", &record(1, saw_platform::account::user_id(), &machine), true);
    drop(lock_holder(&killed));
    let on_seen_locks = disk_runs::locks_are_seen(&saw_platform::sandbox::write::hold(&disk).unwrap()) == Some(true);
    let run = new_run();
    let made = run.new_dir_off_memory("a copy", &[]).unwrap();
    assert_eq!(killed.exists(), !on_seen_locks);
    assert!(made.starts_with(&disk));
    assert!(fs::read_to_string(made.join(RECORD)).unwrap().contains(&machine));
    let probe = fs::File::open(made.join(disk_runs::LOCK_FILE)).unwrap();
    assert!(matches!(probe.try_lock(), Err(fs::TryLockError::WouldBlock)));
    let later = new_run();
    later.new_dir_off_memory("a copy", &[]).unwrap();
    assert!(made.join(RECORD).exists());
    assert_eq!(later.release(), Vec::<String>::new());
    assert_eq!(run.release(), Vec::<String>::new());
    remove_tree(&room);
}

#[test]
fn a_run_folder_is_made_in_the_held_folder_even_when_its_path_is_swapped() {
    let sandbox = Isolated::new("swapped-disk").unwrap();
    let disk = sandbox.folder("cache/saw/scratch").unwrap();
    let held = saw_platform::sandbox::write::hold(&disk).unwrap();
    let moved = sandbox.root().join("cache/saw/moved");
    fs::rename(&disk, &moved).unwrap();
    fs::create_dir(&disk).unwrap();
    fs::set_permissions(&disk, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(disk_runs::make_run_folder(&held, &disk, &format!("{ROOT_PREFIX}a-copy-")).is_err());
    assert_eq!(fs::read_dir(&disk).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&moved).unwrap().count(), 0);
}

#[test]
fn a_task_folder_lies_in_a_run_folder_of_its_own_and_both_go_with_it() {
    let sandbox = Isolated::new("task-folder").unwrap();
    let temporary = sandbox.folder("temporary").unwrap();
    let task = TaskFolder::new_in(temporary.clone(), "network request").unwrap();
    fs::write(task.path().join("received"), "part of an answer").unwrap();
    let runs: Vec<_> = fs::read_dir(&temporary).unwrap().map(|entry| entry.unwrap().path()).collect();
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert!(task.path().starts_with(&runs[0]) && runs[0].file_name().unwrap().to_str().unwrap().starts_with(ROOT_PREFIX), "{:?}", task.path());
    assert!(runs[0].join(RECORD).exists());
    drop(task);
    assert_eq!(fs::read_dir(&temporary).unwrap().count(), 0);
}
