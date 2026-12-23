//! Hashes bytes with a repository's object format, SHA-1 or SHA-256.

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

/// A running SHA-1 hash, the one git's sha1 object format names objects with.
pub struct Sha1 {
    state: [u32; 5],
    block: [u8; 64],
    held: usize,
    length: u64,
}

impl Sha1 {
    /// Start a hash.
    pub fn new() -> Sha1 {
        Sha1 { state: [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0], block: [0; 64], held: 0, length: 0 }
    }

    /// Add bytes to the hash.
    pub fn update(&mut self, mut bytes: &[u8]) {
        self.length = self.length.wrapping_add(bytes.len() as u64);
        while !bytes.is_empty() {
            let taken = (64 - self.held).min(bytes.len());
            self.block[self.held..self.held + taken].copy_from_slice(&bytes[..taken]);
            self.held += taken;
            bytes = &bytes[taken..];
            if self.held == 64 {
                let block = self.block;
                self.compress(&block);
                self.held = 0;
            }
        }
    }

    /// Give the hash's bytes.
    pub fn finish(mut self) -> [u8; 20] {
        let bits = self.length.wrapping_mul(8);
        self.update(&[0x80]);
        while self.held != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());
        let mut out = [0; 20];
        for (chunk, word) in out.chunks_mut(4).zip(self.state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Fold one 64-byte block into the state.
    fn compress(&mut self, block: &[u8; 64]) {
        let mut words = [0u32; 80];
        for (word, bytes) in words.iter_mut().zip(block.chunks(4)) {
            *word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
        for at in 16..80 {
            words[at] = (words[at - 3] ^ words[at - 8] ^ words[at - 14] ^ words[at - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (at, word) in words.iter().enumerate() {
            let (mixed, constant) = match at {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let next = a.rotate_left(5).wrapping_add(mixed).wrapping_add(e).wrapping_add(constant).wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = next;
        }
        for (state, value) in self.state.iter_mut().zip([a, b, c, d, e]) {
            *state = state.wrapping_add(value);
        }
    }
}

impl Default for Sha1 {
    fn default() -> Self {
        Sha1::new()
    }
}
