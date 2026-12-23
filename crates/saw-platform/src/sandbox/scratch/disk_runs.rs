//! Makes run folders, each locked while its run or a program it started lives, and removes those whose run is gone.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_utils::data_value::Value;
use saw_utils::json::document::Document;
use saw_utils::json::ordered::Ordered;
use saw_utils::json::reading::loads;
use saw_utils::json::writing::{Style, to_string};

use super::{RECORD, ROOT_PREFIX};
use crate::sandbox::write::Folder;

/// The file in a run folder that stays locked while its run, or a program the run started, lives.
pub const LOCK_FILE: &str = "run.lock";
/// How old an unmarked run folder is before a sweep removes it.
const REMNANT_IS_LEFT: Duration = Duration::from_secs(60 * 60);
const MOST_RECORD_BYTES: u64 = 4096;
/// How many run folders one sweep opens.
pub const MOST_OPENED: usize = 64;
/// The local file systems whose locks every process on the machine sees: ext2/3/4, xfs, btrfs, f2fs, zfs and tmpfs.
pub const FILE_SYSTEMS_WITH_SEEN_LOCKS: [u32; 6] = [0xEF53, 0x5846_5342, 0x9123_683E, 0xF2F5_2010, 0x2FC1_2FC1, 0x0102_1994];
/// The file systems, known by name, whose locks every process on the machine sees on a disk of the machine: APFS and HFS+.
pub const NAMED_FILE_SYSTEMS_WITH_SEEN_LOCKS: [&str; 2] = ["apfs", "hfs"];

/// Read this machine's identity, None where it cannot be read.
#[cfg(not(target_os = "macos"))]
pub fn machine_id() -> Option<String> {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .find_map(|path| fs::read_to_string(path).ok().map(|text| text.trim().to_string()).filter(|id| !id.is_empty()))
}

/// Read this machine's identity, None where it cannot be read.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn machine_id() -> Option<String> {
    let mut id = [0u8; 16];
    let wait = libc::timespec { tv_sec: 1, tv_nsec: 0 };
    // SAFETY: `id` has the 16 bytes gethostuuid writes, and `wait` lives for the call.
    if unsafe { libc::gethostuuid(id.as_mut_ptr(), &raw const wait) } != 0 || id == [0; 16] {
        return None;
    }
    Some(id.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// A run folder and the lock its run holds on it.
pub struct RunFolder {
    pub path: PathBuf,
    pub lock: File,
}

/// Give the record of a run: its process, account and machine.
fn run_record(process: u32, uid: Option<u32>, machine: Option<String>) -> String {
    let mut fields = vec![
        ("version".to_string(), Document::Number(2u64.into())),
        ("pid".to_string(), Document::Number(u64::from(process).into())),
    ];
    if let Some(uid) = uid {
        fields.push(("uid".to_string(), Document::Number(u64::from(uid).into())));
    }
    if let Some(machine) = machine {
        fields.push(("machine_id".to_string(), Document::String(machine)));
    }
    to_string(&Document::Object(Ordered(fields)), Style::INDENTED).map(|text| text + "\n").unwrap_or_default()
}

/// Let every program this run starts hold an open file too, and with it the file's lock.
#[allow(unsafe_code)]
fn share_with_programs(file: &File) -> io::Result<()> {
    // SAFETY: the descriptor is open for this call.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) } < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Tell whether every process on this machine sees a lock taken in a folder, None where its file system is not known.
pub fn locks_are_seen(folder: &Folder) -> Option<bool> {
    if let Some(kind) = folder.file_system_type() {
        return Some(FILE_SYSTEMS_WITH_SEEN_LOCKS.contains(&kind));
    }
    let name = folder.file_system_name()?;
    Some(folder.is_on_a_local_disk()? && NAMED_FILE_SYSTEMS_WITH_SEEN_LOCKS.contains(&name.as_str()))
}

/// Make a run folder in a held folder, locked for this run and recording who made it, and leave none when its path leads elsewhere.
pub fn make_run_folder(disk: &Folder, disk_path: &Path, prefix: &str) -> io::Result<RunFolder> {
    let device = disk.device()?;
    for _ in 0..100 {
        let name = OsString::from(format!("{prefix}{}", super::random_name()));
        match disk.make_dir(&name, 0o700) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            made => made?,
        }
        let path = disk_path.join(&name);
        let made = (|| {
            let run = disk.hold_child(&name)?;
            let lock = run.create_file(OsStr::new(LOCK_FILE), 0o600)?;
            lock.lock()?;
            share_with_programs(&lock)?;
            run.create_file(OsStr::new(RECORD), 0o600)?.write_all(run_record(crate::programs::process_id(), super::user_id(), machine_id()).as_bytes())?;
            if !run.is_at(&path) {
                return Err(io::Error::other(format!("{} no longer leads to the folder made", path.display())));
            }
            Ok(RunFolder { path: path.clone(), lock })
        })();
        if made.is_err() {
            disk.remove_on_one_device(&name, device, &crate::mount_points::mount_points(), disk_path);
        }
        return made;
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "no free name"))
}

/// Make the run folder of a run in the system's temporary folder after removing those of gone runs there, None where it cannot be locked.
pub fn make_in_temporary_folder(temp: &Path) -> Option<RunFolder> {
    let real = fs::canonicalize(temp).ok()?;
    let held = crate::sandbox::write::hold(&real).ok()?;
    if locks_are_seen(&held) == Some(false) {
        return None;
    }
    clear_gone_runs(&held, &real);
    make_run_folder(&held, temp, ROOT_PREFIX).ok()
}

/// Remove the folders of gone runs from a held folder that holds any run folder.
pub fn clear_gone_runs(folder: &Folder, path: &Path) {
    if folder.names().is_ok_and(|names| names.iter().any(|name| is_a_run_folder(name)))
        && let Some(sweep) = GoneRunSweep::of_system(folder)
    {
        sweep.remove_gone_runs(folder, path);
    }
}

/// Tell whether a name is one saw gives a run folder.
fn is_a_run_folder(name: &OsStr) -> bool {
    name.to_str().is_some_and(|text| text.starts_with(ROOT_PREFIX))
}

/// Give the run folders one sweep opens: all of a few, and of many a stretch that starts anywhere.
fn some_of(mut names: Vec<OsString>) -> Vec<OsString> {
    if names.len() > MOST_OPENED {
        let start = super::random_number() % names.len() as u64;
        names.rotate_left(start as usize);
        names.truncate(MOST_OPENED);
    }
    names
}

/// Tell whether an entry of a run folder is its record or its lock file.
pub(super) fn is_a_marker(name: &OsStr) -> bool {
    name == RECORD || name == LOCK_FILE
}

/// Tell whether a name ends in the letters saw makes up for a run folder.
fn ends_in_made_up_letters(name: &OsStr) -> bool {
    let made_up = name.to_str().and_then(|text| text.rsplit_once('-')).map_or("", |(_, last)| last);
    made_up.len() == super::NAME_LENGTH && made_up.bytes().all(|letter| super::NAME_LETTERS.contains(&letter))
}

/// Tell whether text is the beginning of a record a run of this account and machine writes.
fn is_cut_short(record: &[u8], uid: u32, machine: &str) -> bool {
    let text = String::from_utf8_lossy(record);
    let process = text.split_once("\"pid\": ").and_then(|(_, rest)| rest.split(',').next()?.parse().ok());
    let whole = run_record(process.unwrap_or(0), Some(uid), Some(machine.to_string()));
    record.len() < whole.len() && whole.as_bytes().starts_with(record)
}

/// Tell whether an old run folder holds nothing but an empty lock file and a record that names no other run.
fn is_an_old_remnant(run: &Folder, lock: Option<&File>, record_is_no_others: bool) -> bool {
    let only_markers = run.names().is_ok_and(|names| names.iter().all(|name| name == LOCK_FILE && lock.is_some_and(is_empty) || record_is_no_others && name == RECORD));
    only_markers && run.unchanged_for().is_some_and(|age| age > REMNANT_IS_LEFT)
}

/// Tell whether an open file holds nothing.
fn is_empty(file: &File) -> bool {
    file.metadata().is_ok_and(|found| found.len() == 0)
}

/// Read the account and machine a run record names.
fn recorded_owner(bytes: &[u8]) -> Option<(u32, String)> {
    let read = loads(std::str::from_utf8(bytes).ok()?).ok()?;
    let uid = match read.get("uid") {
        Some(Value::Integer(uid)) => u32::try_from(uid).ok()?,
        _ => return None,
    };
    Some((uid, read.get("machine_id")?.as_text()?.to_string()))
}

/// What a sweep of a folder goes by: this account, this machine, whether every process sees a lock in the folder, and the mount points.
pub struct GoneRunSweep {
    pub uid: u32,
    pub machine: String,
    pub locks_are_seen: bool,
    pub mounts: BTreeSet<PathBuf>,
}

impl GoneRunSweep {
    /// Read what a sweep of a held folder goes by from the system, None when this account or machine cannot be named.
    pub fn of_system(disk: &Folder) -> Option<GoneRunSweep> {
        Some(GoneRunSweep { uid: super::user_id()?, machine: machine_id()?, locks_are_seen: locks_are_seen(disk) == Some(true), mounts: crate::mount_points::mount_points() })
    }

    /// Remove the run folders this machine and account made whose lock no run holds, in a local folder where no other account can move them, and give their names.
    pub fn remove_gone_runs(&self, disk: &Folder, disk_path: &Path) -> Vec<OsString> {
        let out_of_reach = disk.owned_alone_by(self.uid).unwrap_or(false) || disk.keeps_entries_to_their_owners(self.uid).unwrap_or(false);
        if !self.locks_are_seen || !out_of_reach {
            return Vec::new();
        }
        let (Ok(device), Ok(names)) = (disk.device(), disk.names()) else { return Vec::new() };
        let mut removed = Vec::new();
        for name in some_of(names.into_iter().filter(|name| is_a_run_folder(name)).collect()) {
            let Ok(run) = disk.hold_child(&name) else { continue };
            let made_by_saw = ends_in_made_up_letters(&name) && run.is_open_to_its_owner_only().unwrap_or(false);
            if !made_by_saw || !run.owned_alone_by(self.uid).unwrap_or(false) {
                continue;
            }
            let record = run.read_regular_entry(OsStr::new(RECORD), MOST_RECORD_BYTES).ok().flatten().filter(|bytes| bytes.len() as u64 <= MOST_RECORD_BYTES);
            let recorded_here = record.as_deref().and_then(recorded_owner) == Some((self.uid, self.machine.clone()));
            let unfinished = record.is_some_and(|bytes| is_cut_short(&bytes, self.uid, &self.machine));
            let lock = match run.open_regular_file(OsStr::new(LOCK_FILE)) {
                Ok(lock) if lock.try_lock().is_ok() => Some(lock),
                Ok(_) => continue,
                Err(_) => None,
            };
            let ended = recorded_here && lock.as_ref().is_some_and(is_empty);
            if !ended && !is_an_old_remnant(&run, lock.as_ref(), recorded_here || unfinished) {
                continue;
            }
            if self.remove_all_but_markers(&run, device, &disk_path.join(&name)) && disk.remove_on_one_device(&name, device, &self.mounts, disk_path) {
                removed.push(name);
            }
        }
        removed
    }

    /// Remove what a run folder holds besides its record and lock file, telling whether nothing else is left.
    fn remove_all_but_markers(&self, run: &Folder, device: u64, path: &Path) -> bool {
        let Ok(names) = run.names() else { return false };
        names.iter().filter(|name| !is_a_marker(name)).fold(true, |all, name| run.remove_on_one_device(name, device, &self.mounts, path) && all)
    }
}
