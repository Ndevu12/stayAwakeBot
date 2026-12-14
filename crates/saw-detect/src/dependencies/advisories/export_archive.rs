//! Reads an OSV export archive as main's `saw db update` reads one: each `.json` entry streamed from
//! the file and parsed, an entry that is not JSON skipped, and each advisory that names something
//! to match normalised.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use saw_utils::archive::{Archive, ArchiveError};
use saw_utils::json::reading::loads_bytes;
use saw_utils::read_error::ReadErrorKind;

use super::osv::OsvRecord;
use super::osv_reading::parse_osv_record;
use super::raised::Raised;

/// Build the exception of an archive the reader refuses. Takes the refusal. Returns it.
fn refused(error: ArchiveError) -> Raised {
    Raised::new("BadZipFile", error.to_string())
}

/// Read every advisory an export archive holds. Takes the archive's path. Returns the records in the
/// order the archive lists them, or the exception that stops the update: an archive refused, an
/// entry that is not UTF-8 or nests too deeply, or a malformed advisory field.
pub fn exported_records(archive_path: &Path) -> Result<Vec<OsvRecord>, Raised> {
    let file = File::open(archive_path).map_err(|error| Raised::from_io(&error))?;
    let mut archive = Archive::open(BufReader::new(file)).map_err(refused)?;
    let mut records = Vec::new();
    for index in 0..archive.entries().len() {
        if !archive.entries()[index].name().ends_with(".json") {
            continue;
        }
        let mut bytes = Vec::new();
        archive
            .open_entry(index)
            .map_err(refused)?
            .read_to_end(&mut bytes)
            .map_err(|error| ArchiveError::carried_by(&error).map_or_else(|| Raised::from_io(&error), refused))?;
        let raw = match loads_bytes(&bytes) {
            Ok(raw) => raw,
            Err(error) if error.exception() == ReadErrorKind::JSONDecodeError => continue,
            Err(error) => return Err(Raised::from_json(&error)),
        };
        records.extend(parse_osv_record(&raw)?);
    }
    Ok(records)
}
