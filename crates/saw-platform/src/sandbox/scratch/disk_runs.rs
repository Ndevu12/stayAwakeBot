//! Makes run folders in saw's disk scratch folder, each locked for its run's life, and removes those whose run is gone.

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

/// Read this machine's identity, None where it cannot be read.
pub fn machine_id() -> Option<String> {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .find_map(|path| fs::read_to_string(path).ok().map(|text| text.trim().to_string()).filter(|id| !id.is_empty()))
}

/// A run folder made in saw's disk scratch folder, and the lock its run holds on it.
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

/// Make a run folder in the held disk folder, locked for this run and recording who made it, and leave none when its path leads elsewhere.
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
            disk.remove_on_one_device(&name, device, &crate::mount_points::mount_points(), &path);
        }
        return made;
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "no free name"))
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

/// Remove the run folders this machine and account made whose lock no run holds, in a disk folder this account alone may write, and give their names.
pub fn remove_gone_runs(disk: &Folder, disk_path: &Path, uid: u32, machine: &str) -> Vec<OsString> {
    if !disk.owned_alone_by(uid).unwrap_or(false) {
        return Vec::new();
    }
    let (Ok(device), Ok(names)) = (disk.device(), disk.names()) else { return Vec::new() };
    let mounts = crate::mount_points::mount_points();
    let mut removed = Vec::new();
    for name in names.into_iter().filter(|name| name.to_str().is_some_and(|text| text.starts_with(ROOT_PREFIX))) {
        let Ok(run) = disk.hold_child(&name) else { continue };
        if !run.owned_alone_by(uid).unwrap_or(false) {
            continue;
        }
        let record = run.read_regular_entry(OsStr::new(RECORD), MOST_RECORD_BYTES).ok().flatten().filter(|bytes| bytes.len() as u64 <= MOST_RECORD_BYTES);
        if record.and_then(|bytes| recorded_owner(&bytes)) != Some((uid, machine.to_string())) {
            continue;
        }
        let Ok(lock) = run.open_regular_file(OsStr::new(LOCK_FILE)) else { continue };
        if lock.try_lock().is_err() {
            continue;
        }
        drop(run);
        if disk.remove_on_one_device(&name, device, &mounts, &disk_path.join(&name)) {
            removed.push(name);
        }
    }
    removed
}
