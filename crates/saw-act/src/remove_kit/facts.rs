//! The facts about a staging kit worth keeping once it is gone: when it was made and changed, the
//! digests of its manifests, and the packages its lockfile records.

use std::fs::{self, Metadata};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads_bytes;
use saw_utils::json::writing::{Style, to_string};
use saw_utils::local_time::{Now, iso_text, microseconds_of_float_seconds};
use saw_utils::read_error::ReadErrorKind;

use crate::PassStopped;

const NODE_MODULES: &str = "node_modules/";

/// What the record of a removed kit holds: its facts, or the time it was found alone.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(super) enum Kept {
    Facts {
        found_at: String,
        created: Option<String>,
        changed: String,
        modified: String,
        package_json_sha256: Option<String>,
        package_lock_sha256: Option<String>,
        packages: Vec<Package>,
    },
    FoundAt {
        found_at: String,
    },
}

/// A package a lockfile records, and its version or nothing.
#[derive(Debug, Serialize)]
pub(super) struct Package {
    name: SurrogateText,
    version: SurrogateText,
}

fn utc_text(utc_microseconds: i128) -> String {
    iso_text(&Now { utc_microseconds, local_offset_seconds: 0 })
}

fn stamp(seconds: i64, nanoseconds: i64) -> String {
    utc_text(microseconds_of_float_seconds(seconds as f64 + nanoseconds as f64 * 1e-9))
}

#[cfg(target_os = "macos")]
fn created(found: &Metadata) -> Option<String> {
    use std::os::macos::fs::MetadataExt as MacMetadata;
    Some(stamp(found.st_birthtime(), found.st_birthtime_nsec()))
}

#[cfg(not(target_os = "macos"))]
fn created(_found: &Metadata) -> Option<String> {
    None
}

fn digest(bytes: Option<&Vec<u8>>) -> Option<String> {
    bytes.map(|bytes| Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect())
}

/// List the packages a lockfile records by name and version, stopping at a lockfile nested too deep.
fn packages(lock: Option<&Vec<u8>>) -> Result<Vec<Package>, PassStopped> {
    let bytes = lock.filter(|lock| !lock.is_empty()).map_or(&b"{}"[..], Vec::as_slice);
    let document = match loads_bytes(bytes) {
        Ok(document) => document,
        Err(error) if error.exception() == ReadErrorKind::RecursionError => return Err(PassStopped(error.to_string())),
        Err(_) => return Ok(Vec::new()),
    };
    if document.as_map().is_none() {
        return Ok(Vec::new());
    }
    let Some(entries) = document.get("packages").filter(|packages| packages.is_truthy()) else { return Ok(Vec::new()) };
    let Some(entries) = entries.as_map() else { return Ok(Vec::new()) };
    let mut found: Vec<Package> = entries
        .iter()
        .filter_map(|(key, entry)| {
            let key = key.to_surrogate_text()?;
            let name = key.view().strip_prefix(NODE_MODULES)?.to_text();
            entry.as_map()?;
            let version = entry.get("version").and_then(|version| version.to_surrogate_text()).unwrap_or(SurrogateText::Text(String::new()));
            Some(Package { name, version })
        })
        .collect();
    found.sort_by_cached_key(|package| (package.name.code_points(), package.version.code_points()));
    Ok(found)
}

/// Gather the facts about a kit, its manifests read by `read`.
pub(super) fn kept(folder: &Path, now: &Now, read: &dyn Fn(&str) -> Option<Vec<u8>>) -> Result<Kept, PassStopped> {
    let found_at = utc_text(now.utc_microseconds);
    let Ok(found) = fs::symlink_metadata(folder) else { return Ok(Kept::FoundAt { found_at }) };
    let manifest = read("package.json");
    let lock = read("package-lock.json");
    Ok(Kept::Facts {
        found_at,
        created: created(&found),
        changed: stamp(found.ctime(), found.ctime_nsec()),
        modified: stamp(found.mtime(), found.mtime_nsec()),
        package_json_sha256: digest(manifest.as_ref()),
        package_lock_sha256: digest(lock.as_ref()),
        packages: packages(lock.as_ref())?,
    })
}

/// Write what is kept as main writes it, indented by two.
pub(super) fn written(kept: &Kept) -> Option<String> {
    to_string(kept, Style::INDENTED).ok()
}
