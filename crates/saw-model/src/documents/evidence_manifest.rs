//! The evidence folder `saw investigate` collects: its manifest, the chain of custody of every file,
//! and the record each repository's collection leaves.

use serde::{Deserialize, Serialize};

/// The name of the manifest at the top of an evidence folder.
pub const MANIFEST_FILE: &str = "manifest.json";
/// What a file saw wrote itself names as its source.
pub const WRITTEN_BY_SAW: &str = "saw";

/// The chain of custody of an evidence folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceManifest {
    pub saw_version: String,
    pub collected_at: String,
    pub accounts: Vec<String>,
    /// The accounts whose repositories GitHub could not list, with none of them collected.
    #[serde(default)]
    pub unlisted_accounts: Vec<UnlistedAccount>,
    pub files: Vec<EvidenceFile>,
}

/// An account whose repositories could not be listed, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlistedAccount {
    pub account: String,
    pub reason: String,
}

impl EvidenceManifest {
    /// Reads a manifest from the JSON bytes saw wrote.
    pub fn from_json(bytes: &[u8]) -> Result<EvidenceManifest, String> {
        serde_json::from_slice(bytes).map_err(|error| error.to_string())
    }
}

/// One collected file: its path inside the folder, its digest and size, and where it came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceFile {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    pub source: String,
    pub collected_at: String,
}

/// What collecting one repository gave: the commits pinned, the ones GitHub no longer serves, and
/// why the repository holds no bundle, when it holds none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectRecord {
    pub recovered: Vec<String>,
    pub unretrievable: Vec<String>,
    pub collected_at: String,
    pub source: String,
    pub empty_repository: bool,
    pub failure: Option<String>,
}
