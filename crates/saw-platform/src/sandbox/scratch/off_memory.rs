//! Makes a run's large folders on disk when its temporary folder keeps files in memory.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::{Scratch, make_private_folder_in_place};

impl Scratch {
    /// Make a folder in saw's disk folder when this run's root keeps files in memory and that folder lies outside every avoided one, else under the root.
    pub fn new_dir_off_memory(&self, purpose: &str, avoiding: &[&Path]) -> io::Result<PathBuf> {
        if let Some(made) = self.disk_folder_for(avoiding).and_then(|disk| self.disk_run_folder(&disk, purpose)) {
            return Ok(made);
        }
        self.new_dir(purpose, None)
    }

    /// Give saw's disk folder when the run's root is in memory and that folder is on disk outside every avoided folder.
    fn disk_folder_for(&self, avoiding: &[&Path]) -> Option<PathBuf> {
        let disk = self.disk_folder.as_deref()?;
        (self.storage.is_memory_backed(&self.root().ok()?) == Some(true)).then_some(())?;
        let resolved = resolved(disk);
        if avoiding.iter().map(|folder| self::resolved(folder)).any(|folder| !folder.is_absolute() || resolved.starts_with(folder)) {
            return None;
        }
        make_private_folder_in_place(&resolved).ok()?;
        (self.storage.is_memory_backed(&resolved) == Some(false)).then_some(resolved)
    }

    /// Make a locked run folder in the held disk folder when this account alone may write there, removing gone runs' folders first once a run.
    #[cfg(unix)]
    fn disk_run_folder(&self, disk: &Path, purpose: &str) -> Option<PathBuf> {
        use super::disk_runs::{machine_id, make_run_folder, remove_gone_runs};
        use super::{Area, ROOT_PREFIX, slug};
        let held = crate::sandbox::write::hold(disk).ok()?;
        let uid = super::user_id()?;
        held.owned_alone_by(uid).ok().filter(|alone| *alone)?;
        if !self.disk_folder_swept.swap(true, std::sync::atomic::Ordering::Relaxed) {
            if let Some(machine) = machine_id() {
                remove_gone_runs(&held, disk, uid, &machine);
            }
        }
        let made = make_run_folder(&held, disk, &format!("{ROOT_PREFIX}{}-", slug(purpose))).ok()?;
        self.hold(Area { path: made.path.clone(), purpose: purpose.to_string(), teardown: None, kept: false, lock: Some(made.lock) });
        Some(made.path)
    }

    /// Make no run folder on disk on this system.
    #[cfg(not(unix))]
    fn disk_run_folder(&self, _disk: &Path, _purpose: &str) -> Option<PathBuf> {
        None
    }
}

/// Resolve the links in the part of a path that exists, keeping the rest as written.
fn resolved(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut missing = Vec::new();
    let mut existing = absolute.as_path();
    loop {
        if let Ok(real) = fs::canonicalize(existing) {
            return missing.iter().rev().fold(real, |path, name| path.join(name));
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                missing.push(name.to_os_string());
                existing = parent;
            }
            _ => return absolute,
        }
    }
}
