//! What saw has already verified for a repository's pushes, under which policy, and what it has
//! still to read.

mod loading;
mod saving;

use std::cmp::Ordering;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;
use sha2::{Digest, Sha256};

use crate::policy::PolicyFingerprint;

pub use loading::Loaded;
pub use crate::ledger::record_file::{LoadProblem, MAX_RECORD_NESTING, UnreadableRecord};
pub use saving::SaveError;

/// The most verified versions a record holds.
pub const MAX_VERIFIED: usize = 200_000;
/// The most versions still to read, and the most unlisted commits, a caller keeps in a record.
pub const MAX_PENDING: usize = 200_000;

/// Name one stored version of one path. Takes the path and the object id. Returns the first 40
/// hex digits of the SHA-256 of the path's bytes, a NUL byte and the object id, or None when the
/// path holds a lone surrogate `surrogateescape` cannot write or the object id holds any.
pub fn version_key(path: &SurrogateText, oid: &SurrogateText) -> Option<String> {
    let mut bytes = encoded(path)?;
    bytes.push(0);
    bytes.extend_from_slice(oid.as_str()?.as_bytes());
    let digest = Sha256::digest(&bytes);
    Some(digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>()[..40].to_string())
}

/// The verified versions and the versions still to read, for one repository.
#[derive(Debug, Clone)]
pub struct PushRecord {
    path: PathBuf,
    policy: Option<PolicyFingerprint>,
    verified: HashSet<SurrogateText>,
    /// The versions still to read: each a mapping whose `path`, `oid` and `commit` are text, kept
    /// whole and written back unchanged.
    pub pending: Vec<Value>,
    /// The commits whose files are still to list: each a mapping whose `commit` and `role` are text
    /// and whose `parents` is a list of text, kept whole and written back unchanged.
    pub unlisted: Vec<Value>,
}

impl PushRecord {
    /// Make an empty record. Takes where it is kept and the policy, none when it has no name.
    /// Returns the record.
    pub fn new(path: PathBuf, policy: Option<&PolicyFingerprint>) -> PushRecord {
        PushRecord { path, policy: policy.cloned(), verified: HashSet::new(), pending: Vec::new(), unlisted: Vec::new() }
    }

    /// Return where the record is kept.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the named policy the record holds verified versions under, or None for an unnamed one.
    pub fn policy(&self) -> Option<&PolicyFingerprint> {
        self.policy.as_ref()
    }

    /// Return how many verified versions the record holds.
    pub fn verified_count(&self) -> usize {
        self.verified.len()
    }

    /// Tell whether a version was verified clean under the record's policy. Takes the path and the
    /// object id. Returns the answer, never yes under a policy with no name.
    pub fn is_verified(&self, path: &SurrogateText, oid: &SurrogateText) -> bool {
        self.policy.is_some()
            && version_key(path, oid).is_some_and(|key| self.verified.contains(&SurrogateText::Text(key)))
    }

    /// Record a version as verified clean, while the record has room and its policy has a name.
    /// Takes the path and the object id.
    pub fn mark_verified(&mut self, path: &SurrogateText, oid: &SurrogateText) {
        if self.policy.is_none() || self.verified.len() >= MAX_VERIFIED {
            return;
        }
        if let Some(key) = version_key(path, oid) {
            self.verified.insert(SurrogateText::Text(key));
        }
    }
}

/// Order two texts by their code points, as Python orders str. Takes them. Returns the order.
fn by_code_point(first: &SurrogateText, second: &SurrogateText) -> Ordering {
    match (first.as_str(), second.as_str()) {
        (Some(first), Some(second)) => first.cmp(second),
        _ => first.code_points().cmp(&second.code_points()),
    }
}
