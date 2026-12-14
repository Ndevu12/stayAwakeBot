//! Tells a folder that holds a known worm's staging kit, by the packaged staging kit data.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use saw_platform::files::{self, Follow};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads_bytes;
use saw_utils::yaml;

const PACKAGED_KITS: &str = include_str!("../../../../src/stayawake/bots/security/data/staging_kits.yml");
const LARGEST_MANIFEST: u64 = 64 * 1024;

/// The mark in the name of what `saw harden` moved aside from a location.
pub const HELD_ASIDE_MARK: &str = ".saw-held-";
/// The mark in the name of what `saw harden` is removing from a location.
pub const REMOVING_MARK: &str = ".saw-removing-";

/// One kit: the manifest its folder holds, the only keys that manifest holds, and the packages it
/// may depend on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kit {
    pub manifest: String,
    pub only_keys: BTreeSet<String>,
    pub packages: BTreeSet<String>,
}

/// Why a staging kit could not be told.
#[derive(Debug)]
pub enum KitError {
    /// The staging kit data is malformed.
    MalformedData(String),
    /// A folder or manifest is there and could not be read.
    Unreadable(io::Error),
}

impl std::fmt::Display for KitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KitError::MalformedData(why) => f.write_str(why),
            KitError::Unreadable(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for KitError {}

fn names(raw: &Value, field: &str) -> Result<BTreeSet<String>, String> {
    let listed = raw.get(field);
    let items: Option<Vec<String>> = listed.as_ref().and_then(Value::as_list).filter(|items| !items.is_empty()).and_then(|items| {
        items.iter().map(|name| name.as_text().filter(|name| !name.is_empty()).map(String::from)).collect()
    });
    items.map(|items| items.into_iter().collect()).ok_or_else(|| format!("a staging kit needs a non-empty list of names in `{field}`"))
}

/// Read staging kits from their data's text. Takes the text. Returns the kits, or why the data is
/// malformed.
pub fn kits_from_text(text: &str) -> Result<Vec<Kit>, String> {
    let data = yaml::load(text).map_err(|error| error.to_string())?;
    let entries = data.get("kits").and_then(|kits| kits.as_list().map(|items| items.iter().collect::<Vec<_>>()));
    let Some(entries) = entries.filter(|entries| !entries.is_empty()) else { return Err("the staging kits file names no kit".into()) };
    let mut kits = Vec::new();
    for raw in entries {
        let manifest = raw.get("manifest").and_then(|value| value.as_text().map(String::from));
        let Some(manifest) = manifest.filter(|name| !name.is_empty() && !name.contains('/')) else {
            return Err(format!("a staging kit needs a manifest file name: {}", raw.repr_text()));
        };
        kits.push(Kit { manifest, only_keys: names(&raw, "only_keys")?, packages: names(&raw, "packages")? });
    }
    Ok(kits)
}

/// Read the packaged staging kits. Returns them, or why the data is malformed.
pub fn kits() -> Result<&'static [Kit], KitError> {
    static KITS: OnceLock<Result<Vec<Kit>, String>> = OnceLock::new();
    match KITS.get_or_init(|| kits_from_text(PACKAGED_KITS)) {
        Ok(kits) => Ok(kits),
        Err(why) => Err(KitError::MalformedData(why.clone())),
    }
}

/// Read a manifest that is a regular file of bounded size, without following a link or waiting on
/// anything that is not a file. Takes its path. Returns what it holds, or none for a manifest that
/// is missing, not a regular file, too large or not JSON.
fn manifest(path: &Path) -> Result<Option<Value>, KitError> {
    let first = match fs::symlink_metadata(path) {
        Ok(first) => first,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(KitError::Unreadable(error)),
    };
    if !first.file_type().is_file() || first.len() > LARGEST_MANIFEST {
        return Ok(None);
    }
    let replaced = || KitError::Unreadable(io::Error::other(format!("{} could not be read as the file first found there", path.display())));
    let identity = files::identity(path, Follow::NoLinks).map_err(|_| replaced())?;
    let raw = files::read_regular(path, LARGEST_MANIFEST, Follow::NoLinks, Some(identity)).map_err(|_| replaced())?;
    Ok(loads_bytes(&raw).ok().filter(|held| held.as_map().is_some()))
}

/// List the entries beside a location named after it with a mark. Takes the location and the
/// mark. Returns them, oldest name first, or why the folder they would be in could not be read.
fn beside(location: &Path, mark: &str) -> io::Result<Vec<PathBuf>> {
    let prefix = format!("{}{mark}", location.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default());
    let parent = location.parent().unwrap_or(location);
    let listed = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
    let entries = match fs::read_dir(listed) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut found = Vec::new();
    for entry in entries {
        let name = entry?.file_name();
        if name.to_string_lossy().starts_with(&prefix) {
            found.push(parent.join(name));
        }
    }
    found.sort();
    Ok(found)
}

/// List what `saw harden` moved aside from a location. Takes the location. Returns the entries,
/// oldest name first, or why the folder they would be in could not be read.
pub fn held_aside(location: &Path) -> io::Result<Vec<PathBuf>> {
    beside(location, HELD_ASIDE_MARK)
}

/// List what `saw harden` is removing, or could not finish removing, from a location. Takes the
/// location. Returns the entries, oldest name first, or why the folder could not be read.
pub fn being_removed(location: &Path) -> io::Result<Vec<PathBuf>> {
    beside(location, REMOVING_MARK)
}

/// Tell whether a folder, not a link to one, holds a known worm's staging kit. Takes the folder.
/// Returns the answer, or why it could not be told.
pub fn holds_a_kit(folder: &Path) -> Result<bool, KitError> {
    match fs::symlink_metadata(folder) {
        Ok(found) if found.file_type().is_dir() => {}
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(KitError::Unreadable(error)),
    }
    for kit in kits()? {
        if let Some(held) = manifest(&folder.join(&kit.manifest))? {
            if is_a_kit(&kit.manifest, &held)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Collect a mapping's text keys. Takes the value. Returns them, or none for a value that is not a
/// mapping or holds a key that is not plain text.
fn text_keys(value: &Value) -> Option<BTreeSet<String>> {
    value.as_map()?.iter().map(|(key, _)| key.as_text().map(String::from)).collect()
}

/// Tell whether what a manifest holds is a known worm's staging kit's: only the kit's keys, naming
/// one or more of its packages and nothing else. Takes the manifest's file name and what it holds.
/// Returns the answer, or why the kits could not be read.
pub fn is_a_kit(manifest: &str, held: &Value) -> Result<bool, KitError> {
    let keys = text_keys(held);
    for kit in kits()? {
        if kit.manifest != manifest || keys.as_ref() != Some(&kit.only_keys) {
            continue;
        }
        let names_only_packages = kit.only_keys.iter().all(|key| {
            let named = held.get(key);
            named.as_ref().is_some_and(|named| named.as_map().is_some_and(|entries| !entries.is_empty()))
                && named.as_ref().and_then(text_keys).is_some_and(|packages| packages.is_subset(&kit.packages))
        });
        if names_only_packages {
            return Ok(true);
        }
    }
    Ok(false)
}
