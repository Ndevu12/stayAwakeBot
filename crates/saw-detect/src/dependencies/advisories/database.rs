//! Updates the offline advisory database: each ecosystem's export downloaded and read, its records
//! sorted and staged with their digest, then every file and the manifest put in place together.

use std::cell::RefCell;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};

use saw_platform::files::turns::turn_to_change;
use saw_platform::sandbox::scratch::TaskFolder;
use saw_platform::sandbox::write::{AtALink, Mode, StagedFile, WriteError, make_folder, remove_abandoned, staged_with};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::export_archive::exported_records;
use super::export_download::{ExportSource, export_address};
use super::iso_time::Now;
use super::manifest_writing::{Manifest, ManifestEntry, staged_manifest};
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

/// One ecosystem's new records, written beside the ones in place, and what the manifest records for them.
#[derive(Debug)]
pub struct StagedEcosystem {
    pub update: EcosystemUpdate,
    records: StagedFile,
}

/// How old a staged file is before a later update takes it for one that ended.
pub(super) const ABANDONED_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

/// Name the file whose holder changes or reads the database.
pub(super) fn turn_file(cache_dir: &Path) -> PathBuf {
    cache_dir.join("turn.lock")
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
    let folder = TaskFolder::new("advisory export").map_err(|error| Raised::from_io(&error))?;
    let archive_path = folder.path().join("all.zip");
    source.save_export(bucket, &archive_path)?;
    exported_records(&archive_path)
}

/// Download one ecosystem's export and stage its records beside the ones in place.
pub fn stage_ecosystem(ecosystem: &str, cache_dir: &Path, source: &dyn ExportSource) -> Result<StagedEcosystem, Raised> {
    let Some((_, bucket)) = PURL_TO_OSV.iter().find(|(package_type, _)| *package_type == ecosystem) else {
        let supported: Vec<String> = supported_ecosystems().into_iter().map(|name| repr_of_text(&SurrogateText::Text(name.into()))).collect();
        let asked = repr_of_text(&SurrogateText::Text(ecosystem.into()));
        return Err(Raised::new("ValueError", format!("unsupported ecosystem: {asked} (supported: [{}])", supported.join(", "))));
    };
    let folder = cache_dir.join("records");
    make_folder(&folder, None).map_err(|error| written(&error))?;
    remove_abandoned(&folder, "jsonl", ABANDONED_AFTER);
    let mut records = downloaded_records(bucket, source)?;
    records.sort_by_cached_key(|record| (record.id.code_points(), record.affected.first().map(|entry| entry.name.code_points()).unwrap_or_default()));
    let mut hasher = Sha256::new();
    let stopped: RefCell<Option<Raised>> = RefCell::new(None);
    let staged = staged_with(&folder.join(format!("{ecosystem}.jsonl")), Mode::AsAPlainWrite, AtALink::FollowTrusted, |file| {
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
    let staged = staged.map_err(|error| written(&error))?;
    let malicious = records.iter().filter(|record| record.malicious).count();
    let entry = ManifestEntry {
        count: records.len(),
        malicious,
        saved_at: None,
        vulnerabilities: records.len() - malicious,
        sha256: lower_hex(&hasher.finalize()),
        source: export_address(bucket),
    };
    Ok(StagedEcosystem { update: EcosystemUpdate { ecosystem: ecosystem.to_string(), entry }, records: staged })
}

/// Put staged records in place, then the manifest over them, and name the ecosystems put in place. Another update waits meanwhile.
pub fn put_in_place(staged: Vec<StagedEcosystem>, cache_dir: &Path, now: &Now) -> (Vec<EcosystemUpdate>, Result<Manifest, Raised>) {
    let mut updated = Vec::new();
    let _turn = turn_to_change(&turn_file(cache_dir));
    let (manifest, manifest_file) = match staged_manifest(cache_dir, staged.iter().map(|each| &each.update), now) {
        Ok(staged) => staged,
        Err(raised) => return (updated, Err(raised)),
    };
    for StagedEcosystem { update, records } in staged {
        if let Err(error) = records.put_in_place() {
            return (updated, Err(written(&error)));
        }
        updated.push(update);
    }
    let placed = manifest_file.put_in_place().map_err(|error| written(&error));
    (updated, placed.map(|()| manifest))
}

/// Update each ecosystem asked for and write the manifest. Takes the ecosystems, every supported one
/// when none, the database folder, where exports come from, now, and where each progress line goes.
/// Returns the manifest, or the exception that stops the update.
pub fn update(asked: &[String], cache_dir: &Path, source: &dyn ExportSource, now: &Now, log: &mut dyn FnMut(&str)) -> Result<Manifest, Raised> {
    let mut staged = Vec::new();
    for ecosystem in resolved_ecosystems(asked) {
        log(&format!("updating {ecosystem}…"));
        staged.push(stage_ecosystem(&ecosystem, cache_dir, source)?);
    }
    put_in_place(staged, cache_dir, now).1
}
