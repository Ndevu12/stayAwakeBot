//! Makes run folders, each locked for its run's life, and removes those whose run is gone.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use saw_utils::data_value::Value;
use saw_utils::json::document::Document;
use saw_utils::json::ordered::Ordered;
use saw_utils::json::reading::loads;
use saw_utils::json::writing::{Style, to_string};

use super::{RECORD, ROOT_PREFIX};
use crate::sandbox::write::Folder;

/// The file in a run folder its run holds locked while it lives.
pub const LOCK_FILE: &str = "run.lock";
const MOST_RECORD_BYTES: u64 = 4096;
/// The local file systems whose locks every process on the machine sees: ext2/3/4, xfs, btrfs, f2fs, zfs and tmpfs.
pub const FILE_SYSTEMS_WITH_SEEN_LOCKS: [u32; 6] = [0xEF53, 0x5846_5342, 0x9123_683E, 0xF2F5_2010, 0x2FC1_2FC1, 0x0102_1994];

/// Read this machine's identity, None where it cannot be read.
pub fn machine_id() -> Option<String> {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .find_map(|path| fs::read_to_string(path).ok().map(|text| text.trim().to_string()).filter(|id| !id.is_empty()))
}

/// A run folder and the lock its run holds on it.
pub struct RunFolder {
    pub path: PathBuf,
    pub lock: File,
}

/// Give the record of the run making a folder: its process, account and machine.
fn run_record() -> String {
    let mut fields = vec![
        ("version".to_string(), Document::Number(2u64.into())),
        ("pid".to_string(), Document::Number(u64::from(crate::programs::process_id()).into())),
    ];
    if let Some(uid) = super::user_id() {
        fields.push(("uid".to_string(), Document::Number(u64::from(uid).into())));
    }
    if let Some(machine) = machine_id() {
        fields.push(("machine_id".to_string(), Document::String(machine)));
    }
    to_string(&Document::Object(Ordered(fields)), Style::INDENTED).map(|text| text + "\n").unwrap_or_default()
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
            run.create_file(OsStr::new(RECORD), 0o600)?.write_all(run_record().as_bytes())?;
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

/// Read the account and machine a run record names.
fn recorded_owner(bytes: &[u8]) -> Option<(u32, String)> {
    let read = loads(std::str::from_utf8(bytes).ok()?).ok()?;
    let uid = match read.get("uid") {
        Some(Value::Integer(uid)) => u32::try_from(uid).ok()?,
        _ => return None,
    };
    Some((uid, read.get("machine_id")?.as_text()?.to_string()))
}

/// What a sweep of a folder goes by: this account, this machine, the folder's file system and the mount points.
pub struct GoneRunSweep {
    pub uid: u32,
    pub machine: String,
    pub file_system_type: Option<u32>,
    pub mounts: BTreeSet<PathBuf>,
}

impl GoneRunSweep {
    /// Read what a sweep of a held folder goes by from the system, None when this account or machine cannot be named.
    pub fn of_system(disk: &Folder) -> Option<GoneRunSweep> {
        Some(GoneRunSweep { uid: super::user_id()?, machine: machine_id()?, file_system_type: disk.file_system_type(), mounts: crate::mount_points::mount_points() })
    }

    /// Remove the run folders this machine and account made whose lock no run holds, in a local folder where no other account can move them, and give their names.
    pub fn remove_gone_runs(&self, disk: &Folder, disk_path: &Path) -> Vec<OsString> {
        let seen_locks = self.file_system_type.is_some_and(|kind| FILE_SYSTEMS_WITH_SEEN_LOCKS.contains(&kind));
        let out_of_reach = disk.owned_alone_by(self.uid).unwrap_or(false) || disk.keeps_entries_to_their_owners(self.uid).unwrap_or(false);
        if !seen_locks || !out_of_reach {
            return Vec::new();
        }
        let (Ok(device), Ok(names)) = (disk.device(), disk.names()) else { return Vec::new() };
        let mut removed = Vec::new();
        for name in names.into_iter().filter(|name| is_a_run_folder(name)) {
            let Ok(run) = disk.hold_child(&name) else { continue };
            if !run.owned_alone_by(self.uid).unwrap_or(false) {
                continue;
            }
            let record = run.read_regular_entry(OsStr::new(RECORD), MOST_RECORD_BYTES).ok().flatten().filter(|bytes| bytes.len() as u64 <= MOST_RECORD_BYTES);
            if record.and_then(|bytes| recorded_owner(&bytes)) != Some((self.uid, self.machine.clone())) {
                continue;
            }
            let Ok(lock) = run.open_regular_file(OsStr::new(LOCK_FILE)) else { continue };
            if lock.try_lock().is_err() {
                continue;
            }
            drop(run);
            if disk.remove_on_one_device(&name, device, &self.mounts, disk_path) {
                removed.push(name);
            }
        }
        removed
    }
}
