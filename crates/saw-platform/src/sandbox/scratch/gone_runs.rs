//! Records who made each run folder in saw's disk scratch folder, and removes the folders of runs that are gone.

use std::fs;
use std::path::Path;

use saw_utils::data_value::Value;
use saw_utils::json::document::Document;
use saw_utils::json::ordered::Ordered;
use saw_utils::json::reading::loads;
use saw_utils::json::writing::{Style, to_string};

use super::RECORD;
use crate::processes::identity::{Reading, identify};

/// What became of the process that made a run folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunProcess {
    Gone,
    StartedAt(i64),
    Unknown,
}

/// The account, boot and process id namespace of the run sweeping, which a record must match to be judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThisRun {
    pub uid: u32,
    pub boot_id: String,
    pub pid_namespace: u64,
}

impl ThisRun {
    /// Read this run's account, boot and process id namespace, None when any cannot be read.
    pub fn of_system() -> Option<ThisRun> {
        Some(ThisRun { uid: super::user_id()?, boot_id: boot_id()?, pid_namespace: pid_namespace()? })
    }
}

/// Read the id the system gives this boot.
fn boot_id() -> Option<String> {
    let text = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(text.trim().to_string()).filter(|id| !id.is_empty())
}

/// Read the identity of this process's process id namespace.
#[cfg(unix)]
fn pid_namespace() -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata("/proc/self/ns/pid").ok().map(|found| found.ino())
}

/// Read the identity of this process's process id namespace: none on this system.
#[cfg(not(unix))]
fn pid_namespace() -> Option<u64> {
    None
}

/// Write the record of the process making a run folder: its id, account, start time, boot and process id namespace.
pub(super) fn write_run_record(folder: &Path) {
    let pid = crate::programs::process_id();
    let mut fields = vec![("version".to_string(), Document::Number(1u64.into())), ("pid".to_string(), Document::Number(u64::from(pid).into()))];
    if let Some(uid) = super::user_id() {
        fields.push(("uid".to_string(), Document::Number(u64::from(uid).into())));
    }
    if let RunProcess::StartedAt(start_time) = system_run_process(pid) {
        fields.push(("start_time".to_string(), Document::Number(start_time.into())));
    }
    if let Some(boot) = boot_id() {
        fields.push(("boot_id".to_string(), Document::String(boot)));
    }
    if let Some(namespace) = pid_namespace() {
        fields.push(("pid_namespace".to_string(), Document::Number(namespace.into())));
    }
    if let Ok(text) = to_string(&Document::Object(Ordered(fields)), Style::INDENTED) {
        let _ = fs::write(folder.join(RECORD), text + "\n");
    }
}

/// Read what became of a process from the system, Unknown when the system cannot be trusted to say.
pub fn system_run_process(pid: u32) -> RunProcess {
    let (own, own_reading) = identify(crate::programs::process_id());
    if own_reading != Reading::Running || own.is_none() {
        return RunProcess::Unknown;
    }
    match identify(pid) {
        (Some(found), Reading::Running) => RunProcess::StartedAt(found.start_time),
        (_, Reading::Gone) => RunProcess::Gone,
        _ => RunProcess::Unknown,
    }
}

/// What a run folder's record names.
struct RunRecord {
    pid: u32,
    uid: u32,
    start_time: i64,
    boot_id: String,
    pid_namespace: u64,
}

impl RunRecord {
    /// Read a record's fields, None for one that lacks any of them.
    fn read(bytes: &[u8]) -> Option<RunRecord> {
        let read = loads(std::str::from_utf8(bytes).ok()?).ok()?;
        let number = |key: &str| match read.get(key) {
            Some(Value::Integer(number)) => Some(number),
            _ => None,
        };
        let boot_id = read.get("boot_id")?.as_text()?.to_string();
        Some(RunRecord {
            pid: u32::try_from(number("pid")?).ok()?,
            uid: u32::try_from(number("uid")?).ok()?,
            start_time: number("start_time")?,
            boot_id,
            pid_namespace: u64::try_from(number("pid_namespace")?).ok()?,
        })
    }

    /// Tell whether the run is gone: made in an earlier boot, or in this namespace by a process gone or replaced.
    fn is_gone(&self, this_run: &ThisRun, run_process: &dyn Fn(u32) -> RunProcess) -> bool {
        if self.uid != this_run.uid || self.boot_id.is_empty() {
            return false;
        }
        if self.boot_id != this_run.boot_id {
            return true;
        }
        self.pid_namespace == this_run.pid_namespace
            && match run_process(self.pid) {
                RunProcess::Gone => true,
                RunProcess::StartedAt(started) => started != self.start_time,
                RunProcess::Unknown => false,
            }
    }
}

/// Remove the run folders directly in a folder of this account alone whose record shows the run is gone, and give their names.
#[cfg(unix)]
pub fn remove_gone_runs(folder: &Path, this_run: &ThisRun, run_process: &dyn Fn(u32) -> RunProcess) -> Vec<std::ffi::OsString> {
    use crate::sandbox::write::hold;
    const MOST_RECORD_BYTES: u64 = 4096;
    let Ok(scratch) = hold(folder) else { return Vec::new() };
    if !scratch.owned_alone_by(this_run.uid).unwrap_or(false) {
        return Vec::new();
    }
    let (Ok(device), Ok(names)) = (scratch.device(), scratch.names()) else { return Vec::new() };
    let mounts = crate::mount_points::mount_points();
    let mut removed = Vec::new();
    for name in names.into_iter().filter(|name| name.to_str().is_some_and(|text| text.starts_with(super::ROOT_PREFIX))) {
        let gone = scratch.hold_child(&name).ok().is_some_and(|run| {
            run.owned_alone_by(this_run.uid).unwrap_or(false)
                && run
                    .read_regular_entry(std::ffi::OsStr::new(RECORD), MOST_RECORD_BYTES)
                    .ok()
                    .flatten()
                    .filter(|bytes| bytes.len() as u64 <= MOST_RECORD_BYTES)
                    .and_then(|bytes| RunRecord::read(&bytes))
                    .is_some_and(|record| record.is_gone(this_run, run_process))
        });
        if gone && scratch.remove_on_one_device(&name, device, &mounts, &folder.join(&name)) {
            removed.push(name);
        }
    }
    removed
}
