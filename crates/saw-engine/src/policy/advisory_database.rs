//! Names the advisory database a judgement could consult, by the manifest that lists its files.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use saw_platform::files::{Follow, read_regular};
use sha2::{Digest, Sha256};

const MANIFEST: &str = "manifest.json";
const LARGEST_MANIFEST: u64 = 64 << 20;

/// The advisory database in a folder, as a judgement could find it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvisoryDatabase {
    /// The folder holds no manifest.
    Absent,
    /// The SHA-256 of the manifest's bytes, as lower-case hex.
    Manifest(String),
    /// A manifest is there but could not be read.
    Unreadable,
}

impl AdvisoryDatabase {
    /// Name the database in a folder. Takes the database folder. Returns it.
    pub fn in_folder(folder: &Path) -> AdvisoryDatabase {
        let manifest = folder.join(MANIFEST);
        match fs::symlink_metadata(&manifest) {
            Err(error) if error.kind() == ErrorKind::NotFound => AdvisoryDatabase::Absent,
            Err(_) => AdvisoryDatabase::Unreadable,
            Ok(_) => match read_regular(&manifest, LARGEST_MANIFEST, Follow::Links, None) {
                Ok(bytes) => AdvisoryDatabase::Manifest(hex(&Sha256::digest(&bytes))),
                Err(_) => AdvisoryDatabase::Unreadable,
            },
        }
    }
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
