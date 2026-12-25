//! Checks each file a wheel installed against the sha256 its RECORD file wrote at install.

use std::fs;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use saw_platform::files::{Follow, path_of_text, path_text, read_regular};
use saw_platform::system_paths::{common_path, join, normalised};
use saw_utils::csv::{rows, rows_before_failed_read};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::encodings::url_safe_base64::encode_url_safe_unpadded;
use saw_utils::encodings::utf8::without_unfinished_character;
use saw_utils::posix_paths::code_points;

use super::npm_entries::made_absolute;
use super::python::{PythonInstalledTree, RecordOpener, is_folder_itself, sorted_entries};
use super::{InstalledError, ScanPlace, TamperedFile, text_of_code_points};

const DIFFERS: &str = "on-disk bytes differ from the package's RECORD sha256";

/// Write a file's sha256 as RECORD writes it. Takes the file. Returns `sha256=` and the digest in
/// URL-safe base64 without padding, or None when the file is not regular or cannot be read.
fn record_digest(path: &Path) -> Option<String> {
    let bytes = read_regular(path, u64::MAX, Follow::Links, None).ok()?;
    Some(format!("sha256={}", encode_url_safe_unpadded(&Sha256::digest(&bytes))))
}

/// The text main's reader gets from a RECORD file: all of it, or what it read before a read failed.
struct RecordText {
    text: String,
    read_failed: bool,
}

/// Read a RECORD file's text as main opens it. Takes the opener and the file. Returns the text with
/// each byte that is not UTF-8 replaced, up to a read that failed, leaving out a last character cut
/// short there; or None when the file is not regular or cannot be opened.
fn record_text(open_record: &RecordOpener, path: &Path) -> Option<RecordText> {
    let mut bytes = Vec::new();
    let read_failed = open_record(path)?.read_to_end(&mut bytes).is_err();
    let read = if read_failed { without_unfinished_character(&bytes) } else { &bytes };
    Some(RecordText { text: String::from_utf8_lossy(read).into_owned(), read_failed })
}

/// The running state of one integrity check: the bytes left to hash.
struct Check {
    budget: u64,
    largest_file: u64,
    found: Vec<TamperedFile>,
}

/// Find the installed files whose bytes differ from their package's RECORD. Takes the Python tree
/// and the scanned folder. Returns them in order, stopping when the hashing budget is spent, or the
/// error main lets through.
pub(super) fn tampered(tree: &PythonInstalledTree, place: &ScanPlace) -> Result<Vec<TamperedFile>, InstalledError> {
    let mut check = Check { budget: tree.bytes_hashed_at_most, largest_file: tree.largest_file_hashed, found: Vec::new() };
    for site_packages in tree.site_packages(place) {
        let Ok(entries) = sorted_entries(site_packages) else { continue };
        let folder_text = path_text(site_packages).code_points();
        let folder_absolute = made_absolute(&folder_text)?;
        for entry in entries {
            let name = entry.file_name();
            if !name.as_encoded_bytes().ends_with(b".dist-info") || !is_folder_itself(&entry)? {
                continue;
            }
            let label = match tree.read_metadata(&entry.path().join("METADATA"), place)? {
                Some(package) => {
                    let version = package.version.map_or_else(|| "None".to_string(), |version| version.with_surrogates_replaced());
                    SurrogateText::Text(format!("{}@{version}", package.name.with_surrogates_replaced()))
                }
                None => {
                    let mut label = path_text(Path::new(&name)).code_points();
                    label.truncate(label.len() - ".dist-info".len());
                    text_of_code_points(&label)
                }
            };
            if !check.record(&tree.open_record, &entry.path().join("RECORD"), &folder_text, &folder_absolute, &label, place)? {
                return Ok(check.found);
            }
        }
    }
    Ok(check.found)
}

impl Check {
    /// Check the files one RECORD lists. Takes the RECORD opener and file, the site-packages folder's text, as
    /// written and made absolute, the package's label and the scanned folder. Returns whether the
    /// hashing budget lasted, or the error main lets through. A read that fails partway ends the
    /// RECORD as main ends it: the rows read before it are checked, nothing is said and the next
    /// package follows. Each row's file is hashed afresh, as main hashes it.
    fn record(&mut self, open_record: &RecordOpener, record: &Path, folder: &[u32], folder_absolute: &[u32], label: &SurrogateText, place: &ScanPlace) -> Result<bool, InstalledError> {
        let Some(read) = record_text(open_record, record) else { return Ok(true) };
        let records = if read.read_failed { rows_before_failed_read(&read.text) } else { rows(&read.text) };
        for row in records {
            let row = row.map_err(|error| InstalledError::Record { path: record.to_path_buf(), error })?;
            let [listed, expected, ..] = row.as_slice() else { continue };
            if !expected.starts_with("sha256=") {
                continue;
            }
            let file_text = normalised(&join(folder, &code_points(listed)));
            if common_path(&made_absolute(&file_text)?, folder_absolute).as_deref() != Some(folder_absolute) {
                continue;
            }
            if file_text.contains(&0) {
                return Err(InstalledError::NulInName { record: record.to_path_buf() });
            }
            let Some(file) = path_of_text(&text_of_code_points(&file_text)) else { continue };
            let Ok(found) = fs::metadata(&file) else { continue };
            let size = found.len();
            let is_link = fs::symlink_metadata(&file).is_ok_and(|found| found.file_type().is_symlink());
            if is_link || !found.is_file() || size > self.largest_file {
                continue;
            }
            if size > self.budget {
                return Ok(false);
            }
            self.budget -= size;
            if record_digest(&file).is_some_and(|digest| digest != *expected) {
                let relative = place.relative_text_of(&file_text).ok_or_else(|| InstalledError::NotUnderRoot { path: text_of_code_points(&file_text) })?;
                self.found.push(TamperedFile { ecosystem: "pypi", package: label.clone(), path: relative, record: place.relative_text(record), detail: DIFFERS });
            }
        }
        Ok(true)
    }
}
