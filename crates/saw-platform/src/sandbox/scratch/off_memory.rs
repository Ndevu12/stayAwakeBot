//! Makes a run's large folders on disk when its temporary folder keeps files in memory.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use std::sync::atomic::Ordering;

use super::gone_runs::write_run_record;
use super::{Area, ROOT_PREFIX, Scratch, make_private_folder_in_place, make_unique_folder, slug};

impl Scratch {
    /// Make a folder in saw's disk folder when this run's root keeps files in memory and that folder lies outside every avoided one, else under the root.
    pub fn new_dir_off_memory(&self, purpose: &str, avoiding: &[&Path]) -> io::Result<PathBuf> {
        let Some(disk) = self.disk_folder_for(avoiding) else {
            return self.new_dir(purpose, None);
        };
        let made = make_unique_folder(&disk, &format!("{ROOT_PREFIX}{}-", slug(purpose)))?;
        write_run_record(&made);
        self.hold(Area { path: made.clone(), purpose: purpose.to_string(), teardown: None, kept: false });
        Ok(made)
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
        owned_alone(&resolved).then_some(())?;
        if !self.disk_folder_swept.swap(true, Ordering::Relaxed) {
            remove_gone_runs_of_system(&resolved);
        }
        (self.storage.is_memory_backed(&resolved) == Some(false)).then_some(resolved)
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

/// Remove the folders of gone runs in saw's disk folder, judged against this run's own account, boot and namespace.
#[cfg(unix)]
fn remove_gone_runs_of_system(disk: &Path) {
    use super::gone_runs::{ThisRun, remove_gone_runs, system_run_process};
    if let Some(this_run) = ThisRun::of_system() {
        remove_gone_runs(disk, &this_run, &system_run_process);
    }
}

/// Remove nothing: no folder of a gone run is judged on this system.
#[cfg(not(unix))]
fn remove_gone_runs_of_system(_disk: &Path) {}

/// Tell whether a folder belongs to this account and no other account may write in it.
#[cfg(unix)]
fn owned_alone(folder: &Path) -> bool {
    let held = crate::sandbox::write::hold(folder);
    super::user_id().is_some_and(|uid| held.is_ok_and(|held| held.owned_alone_by(uid).unwrap_or(false)))
}

/// Tell whether a folder belongs to this account alone: taken as given on this system.
#[cfg(not(unix))]
fn owned_alone(_folder: &Path) -> bool {
    true
}
