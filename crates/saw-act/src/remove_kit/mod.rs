//! Deletes a known worm's staging kit from where a denial goes, keeping only the facts about it, and
//! reads back whether it is gone.

mod facts;

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use saw_model::host_denials::{LARGEST_KIT_MANIFEST, REMOVING_MARK};
use saw_platform::host_denial::{HostRights, Holder};
use saw_platform::mount_points::mount_points;
use saw_platform::sandbox::paths::real_path;
use saw_platform::sandbox::write::{AtALink, Folder, Mode, WriteError, hold, rename_beside, write_new};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads_bytes;
use saw_utils::local_time::{Now, utc_stamp};

use crate::marked_name::free_name;
use crate::PassStopped;

const MOST_RECORDED_BYTES: u64 = 2 * 1024 * 1024;
const MOST_RECORDS_AT_ONE_TIME: usize = 100;

/// What staging-kit detection knows of the known kits, given by the caller that holds it.
pub trait StagingKitTest {
    /// Name the manifest each known kit's folder holds, or why the kits could not be read.
    fn manifests(&self) -> Result<BTreeSet<String>, String>;
    /// Tell whether what a manifest holds is a known kit's, or why the kits could not be read.
    fn is_a_kit(&self, manifest: &str, held: &Value) -> Result<bool, String>;
    /// Tell whether a folder, not a link to one, holds a known kit, or why it could not be told.
    fn holds_a_kit(&self, folder: &Path) -> Result<bool, String>;
}

/// What deleting a kit did: whether it is gone, what was left where, whether something else was
/// found in its place, and why its facts could not be recorded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Removal {
    pub removed: bool,
    pub left: Option<PathBuf>,
    pub mismatch: bool,
    pub not_recorded: Option<String>,
}

/// Delete the known kit held open at a path, its facts recorded in `capture_dir`, and read back
/// whether it is gone.
pub fn remove(path: &Path, capture_dir: &Path, named_for: Option<&Path>, now: &Now, kits: &dyn StagingKitTest, rights: &HostRights<'_>) -> Result<Removal, PassStopped> {
    let Ok(mut held) = hold(path) else { return Ok(Removal::default()) };
    let owner = held.owned_by(rights.environment).map_err(|error| PassStopped(error.to_string()))?;
    if !(owner == Holder::Operator || (owner == Holder::Root && rights.privileged)) {
        return Ok(Removal::default());
    }
    let Ok(manifests) = kits.manifests() else { return Ok(Removal::default()) };
    if !matches!(holds_a_kit(&held, &manifests, kits), Ok(true)) {
        return Ok(Removal::default());
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else { return Ok(Removal::default()) };
    let Some(removing) = free_name(named_for.unwrap_or(path), REMOVING_MARK, now.utc_microseconds) else { return Ok(Removal::default()) };
    if !held.is_at(path) || rename_beside(parent, name, &removing).is_err() {
        return Ok(Removal::default());
    }
    let renamed = parent.join(&removing);
    if !held.settle_at(&renamed) {
        let _ = rename_beside(parent, &removing, name);
        return Ok(Removal { mismatch: true, ..Removal::default() });
    }
    let kept = facts::kept(&renamed, now, &|manifest| read_manifest(&held, OsStr::new(manifest)));
    let written = facts::written(&kept).ok_or_else(|| "the facts could not be written as JSON".to_string());
    if let Err(why) = written.and_then(|text| record_facts(capture_dir, now, &text)) {
        return Ok(Removal { left: Some(renamed), not_recorded: Some(format!("the record of the kit's facts could not be written: {why}")), ..Removal::default() });
    }
    let device = held.device().map_err(|error| PassStopped(error.to_string()))?;
    let where_ = real_path(parent).join(&removing);
    if empty_held(&held, device, &mount_points(), &where_, &manifests) && held.is_at(&renamed) {
        let _ = held.remove_at(&renamed);
    }
    if fs::symlink_metadata(&renamed).is_err() {
        return Ok(Removal { removed: true, ..Removal::default() });
    }
    Ok(Removal { left: Some(renamed), ..Removal::default() })
}

/// Write the facts to a new record named for the second, a count added past the first.
fn record_facts(capture_dir: &Path, now: &Now, text: &str) -> Result<(), String> {
    let stamp = utc_stamp(now.utc_microseconds);
    for count in 1..=MOST_RECORDS_AT_ONE_TIME {
        let name = if count == 1 { format!("staging-kit-{stamp}.json") } else { format!("staging-kit-{stamp}-{count}.json") };
        match write_new(&capture_dir.join(name), text.as_bytes(), Mode::AsAPlainWrite, AtALink::FollowTrusted) {
            Ok(()) => return Ok(()),
            Err(WriteError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    Err("every record name for that second is taken".into())
}

/// Read a manifest in the held folder, none for a link, anything but a regular file, a larger file
/// or one that cannot be read.
fn read_manifest(held: &Folder, name: &OsStr) -> Option<Vec<u8>> {
    held.read_regular_entry(name, MOST_RECORDED_BYTES).ok().flatten().filter(|raw| raw.len() as u64 <= MOST_RECORDED_BYTES)
}

/// Tell whether the held folder holds a known kit, its manifests read through the folder.
fn holds_a_kit(held: &Folder, manifests: &BTreeSet<String>, kits: &dyn StagingKitTest) -> Result<bool, String> {
    for name in manifests {
        let raw = match held.read_regular_entry(OsStr::new(name), LARGEST_KIT_MANIFEST) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.to_string()),
        };
        let manifest = raw.filter(|raw| raw.len() as u64 <= LARGEST_KIT_MANIFEST).and_then(|raw| loads_bytes(&raw).ok()).filter(|held| held.as_map().is_some());
        if let Some(manifest) = manifest
            && kits.is_a_kit(name, &manifest)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Empty the held folder on its own device, its manifests last, and tell whether it is empty.
fn empty_held(held: &Folder, device: u64, mounts: &BTreeSet<PathBuf>, where_: &Path, manifests: &BTreeSet<String>) -> bool {
    held.make_writable();
    let Ok(mut names) = held.names() else { return false };
    let is_manifest = |name: &OsStr| manifests.iter().any(|manifest| OsStr::new(manifest) == name);
    names.sort_by_key(|name| is_manifest(name));
    let mut complete = true;
    for child in &names {
        if is_manifest(child) && !complete {
            continue;
        }
        if !held.remove_on_one_device(child, device, mounts, where_) {
            complete = false;
        }
    }
    complete
}
