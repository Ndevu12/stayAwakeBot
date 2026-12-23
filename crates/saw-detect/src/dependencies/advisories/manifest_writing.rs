//! Writes the manifest that ties the records files together, as main writes it:
//! keys sorted, indented by two, with the snapshot digest of every records file.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};

use saw_platform::sandbox::write::{AtALink, Mode, StagedFile, make_folder, remove_abandoned, staged_with};
use saw_utils::data_value::Value;
use saw_utils::json::writing::{Style, to_string};

use super::database::{ABANDONED_AFTER, EcosystemUpdate, written};
use super::iso_time::{Now, utc_microseconds_of};
use super::kept_ecosystems::KeptEcosystems;
use super::manifest::{FILTER, OLDER_FILTER, SCHEMA};
use super::raised::Raised;
use super::saved_at::now_iso;
use saw_utils::encodings::hex::lower_hex;

/// What the manifest records for one ecosystem, its fields in the order main sorts them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManifestEntry {
    pub count: usize,
    pub malicious: usize,
    /// When this ecosystem was saved, if later than the database's oldest one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_at: Option<String>,
    pub sha256: String,
    pub source: String,
    pub vulnerabilities: usize,
}

/// The manifest as written, its fields in the order main sorts them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Manifest {
    pub ecosystems: BTreeMap<String, ManifestEntry>,
    pub filter: i64,
    pub generated_at: String,
    pub schema: i64,
    pub snapshot: String,
}

/// Fingerprint a database from its records files' digests: the same data gives the same snapshot.
/// Takes the manifest's ecosystems. Returns the first sixteen hex digits of the digest.
pub fn snapshot_digest(ecosystems: &BTreeMap<String, ManifestEntry>) -> String {
    let mut hasher = Sha256::new();
    for (ecosystem, entry) in ecosystems {
        hasher.update(format!("{ecosystem}:{}\n", entry.sha256).as_bytes());
    }
    lower_hex(&hasher.finalize()[..8])
}

/// Join the updated and the kept ecosystems, and date the whole by its oldest part, blank when unknown.
fn dated(updated: BTreeMap<String, ManifestEntry>, kept: KeptEcosystems, now: &Now) -> (String, BTreeMap<String, ManifestEntry>) {
    let saved_now = now_iso(now);
    let mut ecosystems = kept.entries;
    ecosystems.extend(updated.into_iter().map(|(ecosystem, entry)| (ecosystem, ManifestEntry { saved_at: Some(saved_now.clone()), ..entry })));
    let times: Option<Vec<(i128, String)>> = ecosystems
        .values()
        .map(|entry| entry.saved_at.clone().and_then(|written| Some((utc_microseconds_of(&Value::Text(written.clone()), now)?, written))))
        .collect();
    let generated_at = times.map_or_else(String::new, |times| times.into_iter().min().map_or(saved_now, |(_, written)| written));
    for entry in ecosystems.values_mut() {
        entry.saved_at.take_if(|written| *written == generated_at);
    }
    (generated_at, ecosystems)
}

/// Stage the manifest of a database folder: the ecosystems updated and the others the folder holds,
/// dated by the oldest of them.
pub fn staged_manifest<'u>(cache_dir: &Path, updates: impl Iterator<Item = &'u EcosystemUpdate>, now: &Now) -> Result<(Manifest, StagedFile), Raised> {
    make_folder(cache_dir, None).map_err(|error| written(&error))?;
    remove_abandoned(cache_dir, "json", ABANDONED_AFTER);
    let updated: BTreeMap<String, ManifestEntry> = updates.map(|update| (update.ecosystem.clone(), update.entry.clone())).collect();
    let kept = KeptEcosystems::beside(&updated, cache_dir);
    let filter = if kept.from_an_older_saw { OLDER_FILTER } else { FILTER };
    let (generated_at, ecosystems) = dated(updated, kept, now);
    let manifest = Manifest { snapshot: snapshot_digest(&ecosystems), generated_at, filter, schema: SCHEMA, ecosystems };
    let text = to_string(&manifest, Style::INDENTED).map_err(|error| Raised::new("TypeError", error.to_string()))?;
    let staged = staged_with(&cache_dir.join("manifest.json"), Mode::AsAPlainWrite, AtALink::FollowTrusted, |file| file.write_all(text.as_bytes()))
        .map_err(|error| written(&error))?;
    Ok((manifest, staged))
}
