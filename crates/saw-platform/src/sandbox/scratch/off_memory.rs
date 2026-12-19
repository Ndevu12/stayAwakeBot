//! Makes a run's large folders on disk when its temporary folder keeps files in memory.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::{Area, ROOT_PREFIX, Scratch, make_private_folder_in_place, make_unique_folder, slug};

impl Scratch {
    /// Make a folder in saw's disk folder when this run's root keeps files in memory and that folder lies outside every avoided one, else under the root.
    pub fn new_dir_off_memory(&self, purpose: &str, avoiding: &[&Path]) -> io::Result<PathBuf> {
        let Some(disk) = self.disk_folder_for(avoiding) else {
            return self.new_dir(purpose, None);
        };
        let made = make_unique_folder(&disk, &format!("{ROOT_PREFIX}{}-", slug(purpose)))?;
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
