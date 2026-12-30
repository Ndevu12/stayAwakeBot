//! Finds the container storage and the mounted drives on this machine and words the note, beside
//! the audit's result, that names them as outside it.

use std::fs;
use std::path::{Path, PathBuf};

/// Each container engine by a folder that holds its images and volumes, `~/` for the home folder.
const CONTAINER_STORES: [(&str, &str); 7] = [
    ("Docker", "/var/lib/docker"),
    ("Docker", "~/.local/share/docker"),
    ("Docker", "~/Library/Containers/com.docker.docker"),
    ("Podman", "/var/lib/containers/storage"),
    ("Podman", "~/.local/share/containers/storage"),
    ("Colima", "~/.colima"),
    ("OrbStack", "~/.orbstack"),
];

/// Each folder mounted drives appear in, with how many folders down a drive lies.
const MOUNT_FOLDERS: [(&str, usize); 4] = [("/Volumes", 1), ("/mnt", 1), ("/media", 2), ("/run/media", 2)];

/// The container storage and the mounted drives found on a machine.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UnexaminedStorage {
    /// Each container engine whose storage is present, named once.
    pub container_engines: Vec<&'static str>,
    /// Each mounted drive, by its folder.
    pub mounted_drives: Vec<PathBuf>,
}

impl UnexaminedStorage {
    /// Find the container storage and the mounted drives under a home folder and a system root.
    pub fn under(home: &Path, root: &Path) -> UnexaminedStorage {
        let mut container_engines = Vec::new();
        for (engine, place) in CONTAINER_STORES {
            let folder = place.strip_prefix("~/").map_or_else(|| root.join(place.trim_start_matches('/')), |below| home.join(below));
            if folder.is_dir() && !container_engines.contains(&engine) {
                container_engines.push(engine);
            }
        }
        let mut mounted_drives = Vec::new();
        for (folder, depth) in MOUNT_FOLDERS {
            drives_below(&root.join(folder.trim_start_matches('/')), depth, &mut mounted_drives);
        }
        UnexaminedStorage { container_engines, mounted_drives }
    }

    /// Write the sentence naming what the result does not cover and how to scan it, empty when nothing was found.
    pub fn note(&self) -> String {
        let engines = (!self.container_engines.is_empty()).then(|| format!("container storage ({})", self.container_engines.join(", ")));
        let shown: Vec<String> = self.mounted_drives.iter().map(|drive| drive.display().to_string()).collect();
        let drives = match shown.len() {
            0 => None,
            1 => Some(format!("the mounted drive {}", shown[0])),
            _ => Some(format!("the mounted drives {}", shown.join(", "))),
        };
        let how = match (&engines, &drives) {
            (Some(_), Some(_)) => "scan a drive, or an image's exported files, with `saw scan <folder>`",
            (Some(_), None) => "scan an image's exported files with `saw scan <folder>`",
            (None, Some(_)) => "scan a drive with `saw scan <folder>`",
            (None, None) => return String::new(),
        };
        let named: Vec<String> = engines.into_iter().chain(drives).collect();
        format!("This result does not cover {}: {how}.", named.join(" or "))
    }
}

/// Add each drive a number of folders below a mount folder: a folder of its own, not hidden, that holds something or cannot be read.
fn drives_below(folder: &Path, depth: usize, drives: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(folder) else { return };
    let mut found: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
        .collect();
    found.sort();
    for below in found {
        if depth > 1 {
            drives_below(&below, depth - 1, drives);
        } else if fs::read_dir(&below).map_or(true, |mut held| held.next().is_some()) {
            drives.push(below);
        }
    }
}
