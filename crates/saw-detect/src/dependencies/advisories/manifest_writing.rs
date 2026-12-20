//! Writes the manifest that ties the records files together, as main's `write_manifest` writes it:
//! keys sorted, indented by two, with the snapshot digest of every records file.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};

use saw_platform::sandbox::write::{AtALink, Mode, make_folder, write_with};
use saw_utils::json::writing::{Style, to_string};

use super::database::{EcosystemUpdate, written};
use super::iso_time::Now;
use super::manifest::{FILTER, SCHEMA};
use super::raised::Raised;
use super::saved_at::now_iso;
use saw_utils::encodings::hex::lower_hex;

/// What the manifest records for one ecosystem, its fields in the order main sorts them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManifestEntry {
    pub count: usize,
    pub malicious: usize,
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

/// Write the manifest of a database folder. Takes the folder, each ecosystem's update, a later one
/// of the same ecosystem replacing an earlier one, and now. Returns the manifest, or the exception
/// that stops the write.
pub fn write_manifest(cache_dir: &Path, updates: &[EcosystemUpdate], now: &Now) -> Result<Manifest, Raised> {
    make_folder(cache_dir, None).map_err(|error| written(&error))?;
    let ecosystems: BTreeMap<String, ManifestEntry> = updates.iter().map(|update| (update.ecosystem.clone(), update.entry.clone())).collect();
    let manifest = Manifest { snapshot: snapshot_digest(&ecosystems), generated_at: now_iso(now), filter: FILTER, schema: SCHEMA, ecosystems };
    let text = to_string(&manifest, Style::INDENTED).map_err(|error| Raised::new("TypeError", error.to_string()))?;
    write_with(&cache_dir.join("manifest.json"), Mode::AsAPlainWrite, AtALink::FollowTrusted, |file| file.write_all(text.as_bytes()))
        .map_err(|error| written(&error))?;
    Ok(manifest)
}
