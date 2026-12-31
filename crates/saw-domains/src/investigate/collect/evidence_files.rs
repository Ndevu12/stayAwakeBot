//! Writes evidence files with saw's safe writer and gives each one's manifest entry: its digest, its
//! size and where it came from.

use std::io::Read;
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};

use saw_model::documents::evidence_manifest::EvidenceFile;
use saw_platform::files::{Follow, open_regular};
use saw_platform::sandbox::write::{self, AtALink, Mode};
use saw_utils::encodings::hex::lower_hex;
use saw_utils::json::writing::{Style, to_string};

const EVIDENCE_FILE_MODE: u32 = 0o600;
const EVIDENCE_FOLDER_MODE: u32 = 0o700;
const READ_SIZE: usize = 1 << 16;

/// Makes an evidence folder only its owner may open.
pub(super) fn make_folder(folder: &Path) -> Result<(), String> {
    write::make_folder(folder, Some(EVIDENCE_FOLDER_MODE)).map_err(|error| format!("{} could not be made: {error}", folder.display()))
}

/// Writes a document as indented JSON to a file only its owner may read.
pub(super) fn write_document<T: Serialize>(file: &Path, document: &T) -> Result<(), String> {
    let text = to_string(document, Style::INDENTED).map_err(|error| error.to_string())?;
    write_bytes(file, format!("{text}\n").as_bytes())
}

/// Writes bytes to a file only its owner may read.
pub(super) fn write_bytes(file: &Path, bytes: &[u8]) -> Result<(), String> {
    write::replace(file, bytes, Mode::Set(EVIDENCE_FILE_MODE), AtALink::Refuse).map_err(|error| format!("{} could not be written: {error}", file.display()))
}

/// Gives the manifest entry of a file already written under the evidence folder.
pub(super) fn entry(evidence: &Path, relative: &str, source: &str, collected_at: &str) -> Result<EvidenceFile, String> {
    let (sha256, bytes) = file_digest(&evidence.join(relative))?;
    Ok(EvidenceFile { path: relative.into(), sha256, bytes, source: source.into(), collected_at: collected_at.into() })
}

/// Gives a regular file's sha256 in lowercase hex and its size, never following a link at its name.
pub fn file_digest(file: &Path) -> Result<(String, u64), String> {
    let (mut opened, _) = open_regular(file, Follow::NoLinks, None).map_err(|error| format!("could not be read: {error}"))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; READ_SIZE];
    let mut bytes = 0_u64;
    loop {
        let read = opened.read(&mut buffer).map_err(|error| format!("could not be read: {error}"))?;
        if read == 0 {
            return Ok((lower_hex(&hasher.finalize()), bytes));
        }
        hasher.update(&buffer[..read]);
        bytes += read as u64;
    }
}
