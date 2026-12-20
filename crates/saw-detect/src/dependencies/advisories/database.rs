//! Updates the offline advisory database as main's `saw db update` does: each ecosystem's export
//! downloaded and read, its records sorted and written a line at a time with their digest, and the
//! manifest written over them.

use std::cell::RefCell;
use std::io::{self, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

use saw_platform::sandbox::scratch::{make_unique_folder, remove_tree};
use saw_platform::sandbox::write::{AtALink, Mode, WriteError, make_folder, write_with};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::export_archive::exported_records;
use super::export_download::{ExportSource, export_address};
use super::iso_time::Now;
use super::manifest_writing::{Manifest, ManifestEntry, write_manifest};
use super::raised::Raised;
use super::stored_writing::stored_line;
use super::values::repr_of_text;
use crate::dependencies::ecosystems::PURL_TO_OSV;
use saw_utils::encodings::hex::lower_hex;

/// One ecosystem's update: its name and what the manifest records for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcosystemUpdate {
    pub ecosystem: String,
    pub entry: ManifestEntry,
}

/// List the ecosystems the database can hold, by package type. Returns them in main's order.
pub fn supported_ecosystems() -> Vec<&'static str> {
    PURL_TO_OSV.iter().map(|(package_type, _)| *package_type).collect()
}

/// Name the ecosystems to update. Takes the ones asked for. Returns them, or every supported one
/// when none was asked for.
pub fn resolved_ecosystems(asked: &[String]) -> Vec<String> {
    if asked.is_empty() { supported_ecosystems().into_iter().map(String::from).collect() } else { asked.to_vec() }
}

/// Build the exception of a write that did not happen. Takes why. Returns it.
pub(crate) fn written(error: &WriteError) -> Raised {
    match error {
        WriteError::Io(error) => Raised::from_io(error),
        other => Raised::new("OSError", other.to_string()),
    }
}

/// Download an ecosystem's export to a folder of its own and read it, removing the folder after.
fn downloaded_records(bucket: &str, source: &dyn ExportSource) -> Result<Vec<super::osv::OsvRecord>, Raised> {
    let folder = make_unique_folder(&std::env::temp_dir(), "saw-advisories-").map_err(|error| Raised::from_io(&error))?;
    let archive_path = folder.join("all.zip");
    let read = source.save_export(bucket, &archive_path).and_then(|()| exported_records(&archive_path));
    remove_tree(&folder);
    read
}

/// Update one ecosystem: download its export, keep each advisory that names something to match and
/// write its records file. Takes the ecosystem, the database folder and where exports come from.
/// Returns what the manifest records for it, or the exception that stops the update.
pub fn update_ecosystem(ecosystem: &str, cache_dir: &Path, source: &dyn ExportSource) -> Result<EcosystemUpdate, Raised> {
    let Some((_, bucket)) = PURL_TO_OSV.iter().find(|(package_type, _)| *package_type == ecosystem) else {
        let supported: Vec<String> = supported_ecosystems().into_iter().map(|name| repr_of_text(&SurrogateText::Text(name.into()))).collect();
        let asked = repr_of_text(&SurrogateText::Text(ecosystem.into()));
        return Err(Raised::new("ValueError", format!("unsupported ecosystem: {asked} (supported: [{}])", supported.join(", "))));
    };
    make_folder(&cache_dir.join("records"), None).map_err(|error| written(&error))?;
    let mut records = downloaded_records(bucket, source)?;
    records.sort_by_cached_key(|record| (record.id.code_points(), record.affected.first().map(|entry| entry.name.code_points()).unwrap_or_default()));
    let mut hasher = Sha256::new();
    let stopped: RefCell<Option<Raised>> = RefCell::new(None);
    let records_path = cache_dir.join("records").join(format!("{ecosystem}.jsonl"));
    let wrote = write_with(&records_path, Mode::AsAPlainWrite, AtALink::FollowTrusted, |file| {
        let mut file = io::BufWriter::new(file);
        for record in &records {
            let line = stored_line(record).map_err(|raised| {
                let shown = raised.to_string();
                stopped.replace(Some(raised));
                io::Error::other(shown)
            })?;
            file.write_all(line.as_bytes())?;
            hasher.update(line.as_bytes());
        }
        file.flush()
    });
    if let Some(raised) = stopped.take() {
        return Err(raised);
    }
    wrote.map_err(|error| written(&error))?;
    let malicious = records.iter().filter(|record| record.malicious).count();
    let entry = ManifestEntry {
        count: records.len(),
        malicious,
        vulnerabilities: records.len() - malicious,
        sha256: lower_hex(&hasher.finalize()),
        source: export_address(bucket),
    };
    Ok(EcosystemUpdate { ecosystem: ecosystem.to_string(), entry })
}

/// Update each ecosystem asked for and write the manifest. Takes the ecosystems, every supported one
/// when none, the database folder, where exports come from, now, and where each progress line goes.
/// Returns the manifest, or the exception that stops the update.
pub fn update(asked: &[String], cache_dir: &Path, source: &dyn ExportSource, now: &Now, log: &mut dyn FnMut(&str)) -> Result<Manifest, Raised> {
    let mut updates = Vec::new();
    for ecosystem in resolved_ecosystems(asked) {
        log(&format!("updating {ecosystem}…"));
        updates.push(update_ecosystem(&ecosystem, cache_dir, source)?);
    }
    write_manifest(cache_dir, &updates, now)
}
