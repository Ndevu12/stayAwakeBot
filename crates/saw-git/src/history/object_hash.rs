//! Hashes bytes with a repository's object format, SHA-1 or SHA-256.

use saw_utils::digests::sha1::Sha1;
use saw_utils::encodings::hex::lower_hex;
use sha2::{Digest, Sha256};

/// A running hash in one of git's object formats.
pub enum ObjectHasher {
    Sha1(Sha1),
    Sha256(Sha256),
}

impl ObjectHasher {
    /// Start a hash in an object format, None for a format git does not have.
    pub fn for_format(format: &str) -> Option<ObjectHasher> {
        match format {
            "sha1" => Some(ObjectHasher::Sha1(Sha1::new())),
            "sha256" => Some(ObjectHasher::Sha256(Sha256::new())),
            _ => None,
        }
    }

    /// Add bytes to the hash.
    pub fn update(&mut self, bytes: &[u8]) {
        match self {
            ObjectHasher::Sha1(hash) => hash.update(bytes),
            ObjectHasher::Sha256(hash) => Digest::update(hash, bytes),
        }
    }

    /// Give the hash's bytes.
    pub fn finish(self) -> Vec<u8> {
        match self {
            ObjectHasher::Sha1(hash) => hash.finish().to_vec(),
            ObjectHasher::Sha256(hash) => hash.finalize().to_vec(),
        }
    }
}

/// Tell whether a whole object id is the one git gives a blob of this content.
pub fn names_blob(id: &str, content: &[u8]) -> bool {
    let Some(mut hash) = ObjectHasher::for_format(if id.len() == 40 { "sha1" } else { "sha256" }) else { return false };
    hash.update(format!("blob {}\0", content.len()).as_bytes());
    hash.update(content);
    lower_hex(&hash.finish()) == id
}
